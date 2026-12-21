#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Top CLI harness: replay summaries over fixture captures.

Drives the built memveil binary: usage errors, refresh blocks,
device display filtering, the long-lived policy, replay-prefix
equivalence with report, hostile-name escaping, SIGINT
handling, and live-mode failure behavior. Exits nonzero on
the first failure.
"""

import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(ROOT)
sys.path.insert(0, os.path.join(REPO, "tests", "cli"))
from memveil_bin import resolve_memveil_bin
BIN = resolve_memveil_bin()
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
    if not cond:
        print("FAIL %s %s" % (name, detail))
        sys.exit(1)
    print("ok %s" % name)


def replay_navigation_checks():
    def bodies(result):
        check("navigation-command", result.returncode == 0, result.stderr)
        return [part.split("\n", 1) for part in result.stdout.split("--- refresh ")[1:]]

    paced = run(["top", "--interval", "1s", "--full", NESTED], timeout=6)
    fast = run(["top", "--no-wait", "--interval", "1s", "--full", NESTED], timeout=6)
    check("unpaced-same-output", paced.returncode == fast.returncode == 0
          and (paced.stdout, paced.stderr) == (fast.stdout, fast.stderr), fast.stderr)

    grid = ["top", "--no-wait", "--interval=500ms", "--full"]
    all_frames = bodies(run(grid + [NESTED], timeout=6))
    focus = bodies(run(grid + ["--refresh-range=750ms:1250ms", NESTED], timeout=6))
    check("subsecond-grid", [frame[0].split(" @ ")[1].split(" ns")[0] for frame in all_frames]
          == ["1500000000", "2000000000", "2500000000"])
    check("focus-retains-carry-in", len(focus) == 2
          and "@ 2000000000 ns" in focus[0][0]
          and "open_mappings = 1" in focus[0][1]
          and focus[0][1] == all_frames[1][1])
    check("focus-final-equivalence", focus[-1][1] == all_frames[-1][1]
          == run(["report", NESTED]).stdout)
    first = bodies(run(grid + ["--refresh-range", "0ms:1s", NESTED], timeout=6))
    check("focus-half-open", len(first) == 2 and first[0][1] == all_frames[0][1])
    empty = bodies(run(grid + ["--refresh-range", "3s:4s", NESTED], timeout=6))
    check("focus-empty-keeps-summary", len(empty) == 1 and empty[0][1] == all_frames[-1][1])
    strict = run(grid + ["--strict", "--refresh-range=750ms:1250ms", NESTED], timeout=6)
    check("focus-strict-unchanged", strict.returncode == 4 and
          strict.stdout.split("--- refresh ")[-1].split("\n", 1)[1] == focus[-1][1])

    # Before the first orphan release the mapping relationship is
    # uncertain. A prefix must withhold it without poisoning a later
    # frame in which the pre-window release has explained the class.
    pre_window = os.path.join(REPO, "tests", "fixtures", "lifecycle", "pre-window-releases")
    latch_grid = ["top", "--no-wait", "--interval=50ms", "--full"]
    latch_all = bodies(run(latch_grid + [pre_window], timeout=6))
    latch_focus = bodies(run(latch_grid + ["--refresh-range=350ms:450ms", pre_window], timeout=6))
    check("focus-mapping-coverage-independent-of-hidden-rows", len(latch_focus) == 3
          and [frame[1] for frame in latch_focus[:-1]]
          == [frame[1] for frame in latch_all[6:8]]
          and latch_focus[-1][1] == latch_all[-1][1])
    check("mapping-view-early-prefix-still-unknown", "@ 1250000000 ns" in latch_all[4][0]
          and "live_observed_allocation_bytes = unavailable" in latch_all[4][1])
    independent_report = run(["report", pre_window], timeout=6)
    check("mapping-view-recovers-when-observed-evidence-explains-loss",
          independent_report.returncode == 0
          and "live_observed_allocation_bytes = 4096" in independent_report.stdout
          and latch_focus[-1][1] == independent_report.stdout)

    detail_gap = os.path.join(REPO, "tests", "fixtures", "lifecycle", "quality-gap-open")
    gap_replay = bodies(run(latch_grid + ["--refresh-range=300ms:500ms", detail_gap], timeout=6))
    gap_report = run(["report", detail_gap], timeout=6)
    check("mapping-view-does-not-recover-across-observed-gap", gap_report.returncode == 0
          and gap_replay[-1][1] == gap_report.stdout
          and "live_observed_allocation_bytes = unavailable" in gap_report.stdout)

    tdx = os.path.join(REPO, "examples", "tdx-interfaces")
    sealed_grid = ["top", "--no-wait", "--interval=1ms", "--full"]
    sealed_all = bodies(run(sealed_grid + [tdx], timeout=6))
    sealed_focus = bodies(run(sealed_grid + ["--refresh-range=2ms:5ms", tdx], timeout=6))
    check("focus-sealed-prefixes", len(sealed_focus) == 4
          and [frame[1] for frame in sealed_focus[:-1]]
          == [frame[1] for frame in sealed_all[1:4]])
    check("focus-sealed-final", sealed_focus[-1][1] == sealed_all[-1][1]
          and "integrity: verified" in sealed_focus[-1][1])

    for bad in ("", "1s", "1s:1s", "2s:1s", ":1s", "0s:", "0s:99999999999999999999ms"):
        refused = run(["top", "--refresh-range=" + bad, NESTED], timeout=6)
        check("focus-refuses-bad-range", refused.returncode == 2 and not refused.stdout)


def lifetime_bounds_checks():
    def cohort(path, threshold):
        proc = run(["report", "--format", "json", "--long-lived-after", threshold, path], timeout=6)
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
    # 16 of the recorded mappings lived between 1.0 and 1.53 ms.
    check("lifetime-bound-recorded-millisecond-tail", cohort(recorded, "1ms") == (1_000_000, 168, 16, 16, 0))
    check("lifetime-bound-includes-exact-threshold", cohort(NESTED, "1s") == (1_000_000_000, 1, 1, 1, 0))
    check("lifetime-bound-below-threshold", cohort(NESTED, "1001ms") == (1_001_000_000, 1, 0, 0, 0))
    check("lifetime-bound-no-assumed-open-age", cohort(OPEN, "100ms") == (100_000_000, 1, 0, 1, 1))
    open_report = run(["report", "--format", "json", "--long-lived-after=100ms", OPEN], timeout=6)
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
    empty = run(["report", "--format", "json", "--long-lived-after=1ms", attempts_only], timeout=6)
    empty_metrics = {row["name"]: row for row in json.loads(empty.stdout)["metrics"]}
    check("lifetime-bound-no-birth-data-is-unavailable", empty.returncode == 0
          and empty_metrics["mapping_lifetime_observed_births"]["value"] is None
          and empty_metrics["mapping_lifetime_at_least_upper_count"]["value"] is None)
    at_risk = run(["top", "--no-wait", "--interval=500ms", "--refresh-range=1s:1250ms",
                   "--long-lived-after=1001ms", "--full", NESTED], timeout=6)
    interim, final = at_risk.stdout.split("--- refresh ")[1:]
    check("lifetime-bound-upper-can-shrink-with-observed-close", at_risk.returncode == 0
          and "mapping_lifetime_at_least_upper_count = 1" in interim
          and "mapping_lifetime_at_least_upper_count = 0" in final)

    a = run(["report", "--long-lived-after=1ms", recorded], timeout=6)
    t = run(["top", "--no-wait", "--interval=25ms", "--refresh-range=26600ms:26725ms",
             "--long-lived-after=1ms", recorded], timeout=6)
    check("lifetime-bound-replay-keeps-exact-final-report", a.returncode == t.returncode == 0
          and t.stdout.split("--- refresh ")[-1].split("\n", 1)[1] == a.stdout)


def main():
    if not os.path.isfile(BIN):
        print("FAIL top: missing %s (run cargo build --release first)" % BIN)
        sys.exit(1)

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
    # --compact is a no-op alias now: it combines with --device,
    # headlines stay global, the final block honors the filter.
    p = run(["top", "--compact", "--device", "dev-1", NESTED])
    check("compact-device-accepted", p.returncode == 0,
          "exit %d: %s" % (p.returncode, p.stderr))
    check("compact-device-filter", "[device: dev-1]" in p.stdout)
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

    p = run(["top", "--compact", "--interval", "1s", NESTED])
    check("compact-exit", p.returncode == 0, "exit %d: %s"
          % (p.returncode, p.stderr))
    cblocks = [b for b in p.stdout.split("--- refresh ") if b.strip()]
    check("compact-blocks", len(cblocks) == 2,
          "%d blocks" % len(cblocks))
    check("compact-verdict", "verdict: " in cblocks[-1])
    check("compact-headlines", "attempts: " in cblocks[0]
          and "detail: " in cblocks[0]
          and "terminal: " in cblocks[0]
          and "findings: " in cblocks[0])
    check("compact-short", "memveil report " not in cblocks[0]
          and "metrics (" not in cblocks[0])
    check("compact-final-full", "memveil report " in cblocks[-1]
          and "metrics (" in cblocks[-1])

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
          "conversion_requests = 1" in p.stdout)
    p = run(["top", "--interval", "1s", "--device", "nope", SEL])
    check("sel-display-exit", p.returncode == 0)
    check("sel-display-none", "{device=" not in p.stdout)
    check("sel-display-global",
          "conversion_requests = 1" in p.stdout)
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

    # One boundary refresh sleeps a full interval before the final,
    # so the process is guaranteed to be sleeping at 0.5s.
    proc = subprocess.Popen(
        [BIN, "top", "--interval", "1s", NESTED],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.5)
    if proc.poll() is not None:
        out, err = proc.communicate(timeout=8)
        print("FAIL sigint: top exited before the signal (exit %d)"
              % proc.returncode)
        sys.exit(1)
    proc.send_signal(signal.SIGINT)
    try:
        out, err = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate(timeout=8)
        print("FAIL sigint: top ignored SIGINT")
        sys.exit(1)
    check("sigint-exit", proc.returncode == 0,
          "exit %s: %s" % (proc.returncode, err))
    check("sigint-final", "successful_allocations = 1" in out)

    # A stop during a long refresh sleep lands promptly: the
    # wait polls first and sleeps in slices, so an hour-long
    # interval still exits within seconds of SIGTERM.
    proc = subprocess.Popen(
        [BIN, "top", "--interval", "1h", LONG],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.5)
    if proc.poll() is not None:
        out, err = proc.communicate(timeout=8)
        print("FAIL sigterm-long: top exited before the signal (exit %d)"
              % proc.returncode)
        sys.exit(1)
    proc.send_signal(signal.SIGTERM)
    try:
        out, err = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate(timeout=8)
        print("FAIL sigterm-long: top ignored SIGTERM during long sleep")
        sys.exit(1)
    check("sigterm-long-exit", proc.returncode == 0,
          "exit %s: %s" % (proc.returncode, err))
    check("sigterm-long-final", "successful_allocations = 1" in out)

    # Live-mode failures: no collection starts.
    live_env = dict(os.environ)
    live_env.pop("LMB_NATIVE_LIB", None)
    live_out = os.path.join(
        tempfile.mkdtemp(prefix="mvtoplive"), "cap")

    p = run(["top", NESTED, "--output", live_out],
            env=live_env)
    check("live-mode-conflict", p.returncode == 2,
          "exit %d" % p.returncode)
    check("live-mode-conflict-msg",
          "replay" in p.stderr and "live" in p.stderr,
          repr(p.stderr[:160]))

    dummy = os.path.join(REPO, "build", "dummy.o")
    p = run(["top", "--output", live_out, "--object", dummy],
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
          "--duration DurationError(message=bad duration: nope)" in p.stderr,
          repr(p.stderr[:160]))

    p = run(["top", NESTED, "--profiles-dir", "/alt/profiles"])
    check("replay-profiles-refused", p.returncode == 2,
          "exit %d" % p.returncode)
    check("replay-profiles-refused-msg",
          "live options need --output" in p.stderr,
          repr(p.stderr[:160]))

    # Profile resolution runs past the kernel-floor gate, so
    # the admission checks below need x86_64 kernel >= 7,
    # mirroring the record/qualify lanes; parser, replay, and
    # no-bridge checks stay unconditional. The floor refusal
    # itself is pinned fixture-backed in the qualify unit
    # tests (test_plan_below_floor_refuses).
    eligible = False
    major = platform.release().split(".")[0]
    if (platform.machine() == "x86_64" and len(major) > 0
            and all(c in "0123456789" for c in major)):
        eligible = int(major) >= 7
    if not eligible:
        print("skip live-profiles-* (needs x86_64 kernel >= 7)")
    else:
        # The selected cache, not the default, reaches
        # admission: a missing override refuses at profile
        # load, while the default profiles proceed past it.
        missing = os.path.join(
            tempfile.mkdtemp(prefix="mvtopprof"), "no-such-dir")
        p = run(["top", "--output", live_out, "--object", dummy,
                 "--bridge", dummy, "--profiles-dir", missing],
                env=live_env)
        check("live-profiles-missing", p.returncode == 3,
              "exit %d" % p.returncode)
        check("live-profiles-missing-msg",
              "cannot load profiles" in p.stderr,
              repr(p.stderr[:160]))
        check("live-profiles-missing-clean",
              not os.path.exists(live_out), live_out)

        # A malformed manifest in the override refuses the
        # same way: the manifest half of the cache is read
        # from the selected directory.
        bad = os.path.join(tempfile.mkdtemp(prefix="mvtopbad"),
                           "profiles")
        os.makedirs(bad)
        with open(os.path.join(bad, "manifest.txt"), "w") as fh:
            fh.write("linux-x86_64-7.0-reference.json\n\n")
        p = run(["top", "--output", live_out, "--object", dummy,
                 "--bridge", dummy, "--profiles-dir", bad],
                env=live_env)
        check("live-profiles-bad-manifest", p.returncode == 3,
              "exit %d" % p.returncode)
        check("live-profiles-bad-manifest-msg",
              "cannot load profiles" in p.stderr,
              repr(p.stderr[:160]))

        # Receipt-sensitive routing oracle: mint an alternate
        # cache whose reference profile covers the live kernel,
        # with a receipt verifying for this host (live release
        # plus the resolved bridge hash). A verifying receipt
        # admits the profile, so the unsupported extra
        # capability names it; a missing or stale receipt
        # admits nothing. Both verbs must agree on every
        # diagnostic: top consults the selected receipts with
        # the shared checks, never weaker ones.
        live = platform.release()
        ok_obj = os.path.join(REPO, "tests", "fixtures", "elf", "ok.o")
        lc_obj = os.path.join(REPO, "tests", "fixtures", "elf", "lc-ok.o")
        with open(ok_obj, "rb") as fh:
            bridge_sha = hashlib.sha256(fh.read()).hexdigest()

        def sha(c):
            return "sha256:" + c * 64

        doc = json.load(open(os.path.join(
            REPO, "profiles", "linux-x86_64-7.0-reference.json")))
        doc["profile_id"] = "live-synth"
        # The routing oracle needs an unsupported extra
        # capability; the shipped reference now declares
        # lifecycle a live-verified candidate, so force it
        # back for this fixture.
        for cap in doc["capabilities"]:
            if cap["id"] == "mapping-lifecycle":
                cap["status"] = "unsupported"
                cap["hooks"] = []
                cap["reason"] = ("Synthetic routing oracle:"
                                 " extra cap unsupported.")
        doc["identity"]["source"]["revision"] = live
        doc["identity"]["source"]["note"] = (
            "config=%s config_src=file btf=%s format=%s object=%s "
            "image=%s image_bid=%s ring_bytes=131072 "
            "lc_object=%s lc_ring_bytes=131072 "
            "cp_object=%s cp_ring_bytes=131072"
            % (sha("a"), sha("b"), sha("c"), sha("d"), sha("e"),
               "f" * 40, sha("1"), sha("2")))

        def receipt_for(release):
            return {
                "schema_version": "0.1.0",
                "kind": "memveil-qualification-receipt",
                "profile_id": "live-synth", "grade": "local-auto",
                "created_ns": "123456789",
                "kernel": {"arch": "x86_64", "release": release},
                "bindings": {
                    "config": sha("a"), "config_src": "file",
                    "btf": sha("b"), "format": sha("c"),
                    "image": sha("e"), "image_bid": "f" * 40},
                "capabilities": {
                    "attempt-trace": {
                        "status": "qualified",
                        "detail": "synthetic test smoke"},
                    "mapping-lifecycle": {
                        "status": "qualified",
                        "detail": "synthetic test smoke"}},
                "artifacts": {
                    "memveil": "0.1.0",
                    "bridge": "sha256:" + bridge_sha,
                    "objects": {"attempt": sha("d"),
                                "lifecycle": sha("1")}},
                "workload": {
                    "kind": "smoke", "duration_s": "3",
                    "traffic_required": False,
                    "note": "synthetic test receipt"},
            }

        def cache_with(receipt):
            alt = os.path.join(
                tempfile.mkdtemp(prefix="mvtopalt"), "profiles")
            os.makedirs(alt)
            with open(os.path.join(alt, "live-synth.json"), "w") as fh:
                json.dump(doc, fh)
            with open(os.path.join(alt, "manifest.txt"), "w") as fh:
                fh.write("live-synth.json\n")
            if receipt is not None:
                os.makedirs(os.path.join(alt, "receipts"))
                with open(os.path.join(
                        alt, "receipts", "live-synth.json"), "w") as fh:
                    json.dump(receipt, fh)
            return alt

        receipt_cases = [
            ("live-receipt", cache_with(receipt_for(live)),
             "capability mapping-lifecycle unsupported by live-synth"),
            ("live-no-receipt", cache_with(None),
             "no profile satisfies requested capabilities"),
            ("live-stale-receipt",
             cache_with(receipt_for("0.0.0-test")),
             "no profile satisfies requested capabilities"),
        ]
        for tag, alt, want in receipt_cases:
            rec_out = os.path.join(
                tempfile.mkdtemp(prefix="mvtoprec"), "cap")
            top_out = os.path.join(
                tempfile.mkdtemp(prefix="mvtoptop"), "cap")
            rec = run(["record", "--output", rec_out,
                       "--object", ok_obj, "--lc-object", lc_obj,
                       "--bridge", ok_obj, "--profiles-dir", alt,
                       "--capability", "attempt-trace,mapping-lifecycle"],
                      env=live_env)
            top = run(["top", "--output", top_out,
                       "--object", ok_obj, "--lc-object", lc_obj,
                       "--bridge", ok_obj, "--profiles-dir", alt,
                       "--capability", "attempt-trace,mapping-lifecycle"],
                      env=live_env)
            check(tag + "-record-exit", rec.returncode == 3,
                  "exit %d" % rec.returncode)
            check(tag + "-top-exit", top.returncode == 3,
                  "exit %d" % top.returncode)
            rec_diag = rec.stderr.replace("memveil record: ", "").strip()
            top_diag = top.stderr.replace("memveil top: ", "").strip()
            check(tag + "-record-want", rec_diag == want, rec_diag[:160])
            check(tag + "-top-want", top_diag == want, top_diag[:160])
            check(tag + "-same-refusal", rec_diag == top_diag,
                  "record %r top %r"
                  % (rec.stderr[:160], top.stderr[:160]))
            check(tag + "-record-clean",
                  not os.path.exists(rec_out), rec_out)
            check(tag + "-top-clean",
                  not os.path.exists(top_out), top_out)

    # Refusal precedes any write: an occupied dir stays
    # untouched when admission refuses first. The exact
    # exists-refusal needs a bridge, so the VM walkthrough
    # pins exit 3 naming the clash there.
    busy = tempfile.mkdtemp(prefix="mvtopbusy")
    with open(os.path.join(busy, "session.json"), "w") as fh:
        fh.write("{}")
    before = sorted(os.listdir(busy))
    p = run(["top", "--output", busy, "--object", dummy],
            env=live_env)
    check("live-refusal-no-write", p.returncode == 3,
          "exit %d" % p.returncode)
    check("live-refusal-untouched",
          sorted(os.listdir(busy)) == before, busy)

    print("top: CLI harness passed")


if __name__ == "__main__":
    main()
