# SPDX-License-Identifier: GPL-3.0-or-later
"""Owned-file control orchestration without invoking the kernel capture stack."""
import json
import os
import runpy
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

SCRIPT = Path(__file__).resolve().parents[2] / "examples/ordinary-storage-io/run-window.py"
FAKE_MEMVEIL = r'''
import json, os, signal, sys, time
from pathlib import Path

args = sys.argv[1:]
state = Path(os.environ["TEST_STATE"])
case = os.environ.get("TEST_CASE")
def now():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)
with (state / "calls").open("a") as out:
    print(json.dumps(args), file=out)
verb = args[0]
if verb == "doctor":
    denied = case == "local-denied"
    if "--json" in args:
        caps = args[args.index("--capability") + 1].split(",")
        print(json.dumps({"schema_version":"0.1.1", "mode":"passive",
                          "provenance":{"origin":"live"}, "requested":caps,
                          "profile":{"profile_id":"example-id", "matched":True},
                          "capabilities":[{"id":cap,
                                           "status":"unknown" if denied else "available-load-unchecked",
                                           "reason_code":"tracefs-denied" if denied else "available"} for cap in caps]}))
    sys.exit(3 if denied or case == "refused" else 0)
if verb == "record":
    directory = Path(args[args.index("--output") + 1])
    if case == "record-refused":
        sys.exit(3)
    directory.mkdir()
    (state / "read-finished").unlink(missing_ok=True)
    start = now()
    if case == "startup-refused":
        sys.exit(3)
    budget = args[args.index("--max-events-bytes") + 1]
    capped = case == "size-stop" or case == "budget-matrix" and budget == "131072"
    ready_start = start - 50_000_000  # The native ready line reports startup, not attach.
    if case == "slow-start":
        time.sleep(4.2)  # Longer than the duration: the recorder counts from ready.
    ready_line = f"ready session=test-session start_ns={ready_start}\n"
    sys.stdout.write(ready_line * (2 if case == "two-ready" else 1))
    sys.stdout.flush()
    limit = time.monotonic() + (0 if case.startswith("local-") else 0.25 if case == "two-ready" else 2)
    while not (state / "read-finished").exists() and time.monotonic() < limit:
        time.sleep(0.01)
    interrupted = False
    if case == "slow-close":
        def handle_term(_signum, _frame):
            global interrupted
            interrupted = True
        signal.signal(signal.SIGTERM, handle_term)
        close_time = time.monotonic() + 5.2
        while not interrupted and time.monotonic() < close_time:
            time.sleep(0.01)
    end = now() + 100_000_000
    session = {
        "session_id": "wrong-session" if case == "wrong-session" else "test-session",
        "synthetic": False,
        "capture": {
            "mode": "live",
            "finalized": True,
            "end_reason": "signal" if interrupted else (
                "size_limit" if capped else "duration"),
            "window": {
                "start_ns": str(start - (100_000_000 if case == "wrong-floor" else 0)),
                "end_ns": str(end),
            },
        },
    }
    if "--observe-after-ms" in args:
        command, identity, lower, upper = sys.stdin.readline().split()
        assert command == "complete" and identity == "test-session"
        session["schema_version"] = "0.3.4"
        session["capture"]["commitment"] = {"version": "4"}
        if "attempt-trace,copy-actual" in args and case != "copy-unbound":
            session["capture"]["copy_capability_binding"] = "1"
            session["capture"]["integrity"] = {"kinds": {"copy": "2"}}
            hooks = ["fentry:swiotlb_bounce", "fexit:swiotlb_bounce"]
            if case == "copy-wrong-order":
                hooks.reverse()
            if case == "copy-single-hook":
                hooks.pop()
            session["capabilities"] = {"copy_bytes": {
                "status": "partial", "profile_id": "other" if case == "copy-wrong-profile" else "example-id",
                "hooks": hooks}}
        end = int(upper) + (5_000_000 if case in ("follow-up-short", "local-short") else 10_000_000)
        session["capture"]["window"]["end_ns"] = str(end + 1)
        session["workload_boundary"] = {
            "version": "1", "clock": "guest_monotonic_active", "supplier": "local-controller",
            "readiness_ns": str(start), "active_end_ns": str(end),
            "requested_follow_up_ns": "10000000", "rejected": False,
            "receipt": {
                "completion_earliest_ns": lower,
                "completion_latest_ns": str(int(upper) + (case == "follow-up-mismatch")),
                "received_ns": str(int(upper) + 1),
            },
        }
    (directory / "session.json").write_text(json.dumps(session))
    sys.exit(0)
if verb == "report":
    session = json.loads((Path(args[-1]) / "session.json").read_text())
    capped = session["capture"]["end_reason"] == "size_limit"
    print(json.dumps({"session_id":"test-session", "synthetic": False,
                      "quality": {"terminal": {"status": "partial"}},
                      "integrity": {"status":"verified", "commitment":
                          "absent" if case == "unbound" else "verified",
                          "verified_bytes": "2048" if capped else "4096",
                          "verified_events": "1" if capped else "2"}}))
    sys.exit(0)
sys.exit("unexpected memveil command")
'''

FAKE_STORAGE = '''
set -eu
printf '%s\n' "$1" >>"$TEST_STATE/storage"
if [[ $1 == preflight ]]; then
    [[ "$#" -eq 3 ]]
    if [[ "${TEST_CASE:-}" == same-mount ]]; then
        exit 3
    fi
    exit 0
fi
[[ "$#" -eq 2 && $1 == read ]]
touch "$TEST_STATE/read-finished"
if [[ "${TEST_CASE:-}" == short-read ]]; then
    exit 3
fi
'''


class OrdinaryStorageWindow(unittest.TestCase):
    def test_waits_two_minutes_for_ready_and_not_for_a_dead_recorder(self):
        module = runpy.run_path(str(SCRIPT))
        wait = module["wait_ready"]
        clock = [0]
        def after(seconds, ends=None):
            """What the helper gets when ready comes, or the recorder ends, that late."""
            clock[0] = 0
            record = Mock(poll=lambda: 3 if ends is not None and clock[0] >= ends * 1_000_000_000 else None)
            def ready(_path):
                return ("id", 1) if clock[0] >= seconds * 1_000_000_000 else None
            with patch.dict(wait.__globals__, now=lambda: clock[0], ready_from=ready), \
                    patch("time.sleep", lambda _s: clock.__setitem__(0, clock[0] + 1_000_000_000)):
                try:
                    return wait(record, "unused")
                except ValueError:
                    return None
        self.assertEqual(after(100)[0], ("id", 1))
        self.assertIsNone(after(130))
        self.assertLess(clock[0], 125 * 1_000_000_000)
        self.assertIsNone(after(100, ends=5))
        self.assertLess(clock[0], 10 * 1_000_000_000)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.work = self.root / "prepared"
        self.work.mkdir()
        self.output = self.root / "output"
        self.env = {**os.environ, "TEST_STATE": str(self.root)}
        self.fake_memveil = self.root / "memveil"
        self.fake_memveil.write_text(f"#!{sys.executable}\n{FAKE_MEMVEIL}")
        self.fake_memveil.chmod(0o700)
        (self.root / "run.sh").write_text(FAKE_STORAGE)

    def invoke(self, case="", close_allowance=None, extra=()):
        self.assertTrue(SCRIPT.is_file(), "the timed direct-read command is missing")
        driver = self.root / SCRIPT.name
        shutil.copyfile(SCRIPT, driver)
        command = [sys.executable, "-B"]
        if close_allowance is not None:
            code = ("import runpy,sys; main=runpy.run_path(sys.argv.pop(1))['main'];"
                    f"main.__globals__['RECORD_CLOSE_ALLOWANCE_S']={close_allowance};"
                    "raise SystemExit(main())")
            command += ["-c", code]
        return subprocess.run(
            [*command, str(driver), "--memveil", str(self.fake_memveil),
             "--profiles-dir", "profiles", "--profile", "example-id",
             "--capability", "attempt-trace,dma-paths", "--duration", "4",
             *extra, str(self.work), str(self.output)],
            env={**self.env, "TEST_CASE": case},
            capture_output=True, text=True, check=False, timeout=15 if case == "slow-start" else 8,
        )

    def receipt(self):
        return json.loads((self.output / "workload-window.json").read_text())

    def verbs(self):
        calls = self.root / "calls"
        return [json.loads(row) for row in calls.read_text().splitlines()] if calls.exists() else []

    def storage(self):
        return (self.root / "storage").read_text().splitlines()

    def controls(self, case="local-complete", extra=()):
        return self.invoke(case, extra=("--local-controls", "142", "--observe-after-ms", "10", *extra))

    def series(self):
        return json.loads((self.output / "local-controls.json").read_text())

    def test_copy_selector_keeps_timing_separate_from_path_and_source_quality(self):
        selector = "attempt-trace,copy-actual"
        proc = self.controls(extra=("--capability", selector))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for args in self.verbs():
            if args[0] in ("doctor", "record"):
                self.assertEqual(args[args.index("--capability") + 1], selector)
                self.assertEqual(args[args.index("--profile") + 1], "example-id")
        for row in self.series()["trials"]:
            self.assertEqual(row["copy_source"]["status"], "partial")
            self.assertEqual(row["copy_source"]["retained_records"], "2")
            self.assertIsNone(row["control"]["path_witness"])
            self.assertIsNone(row["copy_source"]["workload_exercised"])
            self.assertLessEqual(int(row["readiness_ns"]), int(row["completion_earliest_ns"]))
            self.assertLess(int(row["completion_earliest_ns"]), int(row["completion_latest_ns"]))
            self.assertEqual(int(row["active_end_ns"]) - int(row["completion_latest_ns"]), 10_000_000)

    def test_copy_selection_refuses_missing_profile_marker_and_doctor_denial(self):
        selector = ("--capability", "attempt-trace,copy-actual")
        for opts in (selector, (*selector, "--observe-after-ms", "10", "--profile", "")):
            self.assertEqual(self.invoke(extra=opts).returncode, 2)
            self.assertFalse(self.output.exists())
        self.assertEqual(self.controls("local-denied", selector).returncode, 3)
        self.assertEqual([x[0] for x in self.verbs()], ["doctor"])

    def test_copy_missing_binding_keeps_timing_and_withholds_success(self):
        opts = ("--capability", "attempt-trace,copy-actual", "--observe-after-ms", "10")
        for case, reason in (("copy-unbound", "copy-descriptor-unavailable"),
                             ("copy-single-hook", "copy-descriptor-unavailable"),
                             ("copy-wrong-order", "copy-descriptor-unavailable"),
                             ("copy-wrong-profile", "copy-descriptor-unavailable"),
                             ("follow-up-short", "incomplete-follow-up"),
                             ("short-read", "direct-read-failed")):
            proc = self.invoke(case, extra=opts)
            self.assertEqual(proc.returncode, 3, proc.stderr)
            row = self.receipt()
            self.assertEqual(row["reason"], reason)
            if case == "copy-unbound":
                self.assertEqual(row["post_workload_observed_ns"], "10000000")
                self.assertIsNone(row.get("copy_source"))
            shutil.rmtree(self.output)

    def test_local_controls_balance_positions_keep_held_out_and_never_promote_path(self):
        result = self.controls()
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = self.series()
        self.assertEqual(plan["schema"], "memveil-local-controls-v1")
        self.assertEqual(plan["status"], "contained")
        self.assertEqual(plan["path_witness"], "unavailable")
        rows = plan["trials"]
        self.assertEqual(len(rows), 8)
        self.assertEqual([x["block"] for x in rows], ["initial"] * 4 + ["held-out"] * 4)
        first = [x["phase"] for x in rows[:4]]
        self.assertEqual(set(first), {"idle", "memory-1mib", "memory-8mib", "direct-read-64mib"})
        self.assertEqual([x["phase"] for x in rows[4:]], first[::-1])
        self.assertEqual(self.storage(), ["preflight", "read", "read"])
        expected = {"memory-1mib": "1048576", "memory-8mib": "8388608", "direct-read-64mib": "67108864"}
        for row in rows:
            self.assertEqual(row["status"], "contained")
            self.assertEqual(row["control"]["status"], "completed")
            self.assertEqual(row["control"]["path_status"], "control-completed-path-unconfirmed")
            self.assertIsNone(row["control"]["path_witness"])
            self.assertEqual(row["passive_readiness"]["mode"], "passive")
            self.assertIsNone(row["passive_readiness"]["path_exercised"])
            self.assertEqual(row["post_workload_observed_ns"], "10000000")
            self.assertEqual(row["recording"]["terminal_status"], "partial")
            if row["phase"] == "idle":
                self.assertGreaterEqual(int(row["control"]["completed_units"]), 200000000)
            else:
                self.assertEqual(row["control"]["completed_units"], expected[row["phase"]])
            self.assertNotIn("workload_bytes", row)
        self.assertEqual([x[0] for x in self.verbs()], ["doctor", "record", "report"] * 8)

    def test_local_controls_passive_denial_is_not_a_zero_and_starts_no_record(self):
        result = self.controls("local-denied")
        self.assertEqual(result.returncode, 3, result.stderr)
        plan = self.series()
        self.assertEqual(plan["status"], "unproven")
        self.assertEqual(plan["stop_reason"], "doctor-refused")
        self.assertEqual(self.storage(), ["preflight"])
        self.assertEqual([x[0] for x in self.verbs()], ["doctor"])
        first = plan["trials"][0]
        self.assertIsNone(first["control"]["completed_units"])
        self.assertIsNone(first["control"]["path_witness"])
        self.assertEqual(first["passive_readiness"]["capabilities"][0]["reason_code"], "tracefs-denied")
        self.assertTrue(all(x["status"] == "not-run" for x in plan["trials"][1:]))

    def test_local_controls_follow_up_is_not_completion_or_source_coverage(self):
        result = self.controls("local-short")
        self.assertEqual(result.returncode, 3, result.stderr)
        for row in self.series()["trials"]:
            self.assertEqual(row["status"], "unproven")
            self.assertEqual(row["reason"], "incomplete-follow-up")
            self.assertEqual(row["post_workload_observed_ns"], "5000000")
            self.assertEqual(row["control"]["status"], "completed")
            self.assertEqual(row["control"]["path_status"], "control-completed-path-unconfirmed")

    def test_local_controls_require_explicit_native_horizon_and_private_parent(self):
        result = self.invoke("local-complete", extra=("--local-controls", "4"))
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.output.exists())
        self.root.chmod(0o777)
        result = self.controls()
        self.assertEqual(result.returncode, 3)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.verbs(), [])

    def test_runs_one_read_in_the_same_explicit_verified_window(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.storage(), ["preflight", "read"])
        doctor, record, report = self.verbs()
        self.assertEqual(doctor[0], "doctor")
        self.assertEqual(record[0], "record")
        self.assertEqual(record[1:len(doctor)], doctor[1:])
        self.assertIn("33554432", record)
        self.assertEqual(report[:3], ["report", "--format", "json"])
        receipt = self.receipt()
        self.assertEqual(receipt["status"], "contained")
        self.assertEqual(receipt["workload_bytes"], 64 * 1024 * 1024)
        self.assertLess(int(receipt["start_offset_ns"]), int(receipt["end_offset_ns"]))
        self.assertNotIn("test-session", json.dumps(receipt))

    def test_same_mount_refusal_starts_no_capture_or_read(self):
        result = self.invoke("same-mount")
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(self.storage(), ["preflight"])
        self.assertEqual(self.verbs(), [])
        self.assertFalse(self.output.exists())

    def test_doctor_refusal_starts_no_record_or_read(self):
        self.assertEqual(self.invoke("refused").returncode, 3)
        self.assertEqual(self.storage(), ["preflight"])
        self.assertEqual([x[0] for x in self.verbs()], ["doctor"])
        self.assertEqual(self.receipt()["reason"], "doctor-refused")

    def test_missing_and_duplicate_ready_never_start_the_read(self):
        for case in ("startup-refused", "two-ready"):
            with self.subTest(case=case):
                self.assertEqual(self.invoke(case).returncode, 3)
                self.assertNotIn("read", self.storage())
                self.assertEqual(self.receipt()["reason"], "no-unique-readiness")
                shutil.rmtree(self.output)

    def test_read_failure_and_unverified_window_keep_unproven_status(self):
        cases = {
            "short-read": "direct-read-failed",
            "unbound": "unverified-active-window",
            "wrong-session": "unverified-active-window",
            "wrong-floor": "unverified-active-window",
            "size-stop": "unexpected-end-reason",
        }
        for case, reason in cases.items():
            with self.subTest(case=case):
                result = self.invoke(case)
                self.assertEqual(result.returncode, 3, result.stderr)
                self.assertTrue((self.output / "capture" / "session.json").is_file())
                self.assertEqual(self.receipt()["status"], "unproven")
                self.assertEqual(self.receipt()["reason"], reason)
                (self.root / "read-finished").unlink()
                shutil.rmtree(self.output)

    def test_slow_start_still_contains_the_read(self):
        result = self.invoke("slow-start")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.receipt()["status"], "contained")
        self.assertGreater(int(self.receipt()["end_offset_ns"]), 4_000_000_000)

    def test_a_late_readiness_moves_the_duration_bound_and_keeps_it(self):
        prove = runpy.run_path(str(SCRIPT))["prove"]
        floor = 2_000_000_000
        listening = floor + 3_000_000_000
        cutoff = listening + 4_000_000_000
        ready = ("known", floor - 50_000_000)
        session = {"session_id": "known", "synthetic": False,
                   "capture": {"mode": "live", "finalized": True, "end_reason": "duration",
                               "window": {"start_ns": str(floor), "end_ns": str(cutoff + 1)}}}
        report = {"session_id": "known", "synthetic": False,
                  "integrity": {"status": "verified", "commitment": "verified"}}
        self.assertIsNone(prove(session, report, ready, floor, cutoff - 1, 4, listening)[0])
        self.assertEqual(prove(session, report, ready, floor, cutoff, 4, listening)[0],
                         "outside-requested-window")

    def test_finalization_does_not_extend_the_half_open_active_window(self):
        prove = runpy.run_path(str(SCRIPT))["prove"]
        floor = 2_000_000_000
        cutoff = 6_000_000_000
        end = cutoff + 50_000_000
        ready = ("known", floor - 50_000_000)
        session = {"session_id": "known", "synthetic": False,
                   "capture": {"mode": "live", "finalized": True, "end_reason": "duration",
                               "window": {"start_ns": str(floor), "end_ns": str(end)}}}
        report = {"session_id": "known", "synthetic": False,
                  "integrity": {"status": "verified", "commitment": "verified"}}
        self.assertIsNone(prove(session, report, ready, floor, cutoff - 1, 4)[0])
        self.assertEqual(prove(session, report, ready, floor - 1, cutoff - 1, 4)[0],
                         "outside-capture-window")
        self.assertEqual(prove(session, report, ready, floor, cutoff, 4)[0],
                         "outside-requested-window")
        self.assertEqual(prove(session, report, ready, floor, end, 4)[0],
                         "outside-capture-window")

    def test_native_follow_up_reports_mismatch_and_incomplete_horizon(self):
        for case, reason in (("follow-up-match", None),
                             ("follow-up-short", "incomplete-follow-up"),
                             ("follow-up-mismatch", "workload-receipt-mismatch")):
            with self.subTest(case=case):
                result = self.invoke(case, extra=("--observe-after-ms", "10"))
                self.assertEqual(result.returncode, 3 if reason else 0, result.stderr)
                receipt = self.receipt()
                self.assertEqual(receipt.get("reason"), reason)
                if reason != "workload-receipt-mismatch":
                    self.assertEqual(receipt["post_workload_observed_ns"],
                                     "5000000" if reason else "10000000")
                else:
                    self.assertNotIn("post_workload_observed_ns", receipt)
                shutil.rmtree(self.output)

    def test_late_signal_archive_keeps_report_but_never_certifies_the_workload(self):
        result = self.invoke("slow-close", close_allowance=0.1)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(self.receipt()["status"], "unproven")
        self.assertEqual(self.receipt()["reason"], "record-finalization-timeout")
        self.assertTrue((self.output / "capture.report.json").is_file())
        session = json.loads((self.output / "capture" / "session.json").read_text())
        self.assertEqual(session["capture"]["end_reason"], "signal")

    def test_active_work_consumes_the_same_absolute_completion_budget(self):
        wait_record = runpy.run_path(str(SCRIPT))["wait_record"]
        record = Mock()
        record.wait.return_value = 0
        with patch.dict(wait_record.__globals__, {"now": Mock(return_value=18_000_000_000)}):
            self.assertEqual(wait_record(record, 10_000_000_000, 4), 0)
        record.wait.assert_called_once_with(timeout=41)
        record.reset_mock()
        with patch.dict(wait_record.__globals__, {"now": Mock(return_value=59_000_000_000)}):
            with self.assertRaises(subprocess.TimeoutExpired):
                wait_record(record, 10_000_000_000, 4)
        record.wait.assert_not_called()

    def test_record_cleanup_never_waits_unbounded_after_the_stop_attempt(self):
        stop_record = runpy.run_path(str(SCRIPT))["stop_record"]
        record = Mock(pid=1999)
        record.poll.return_value = None
        record.wait.side_effect = subprocess.TimeoutExpired("owned recorder", timeout=1)
        with patch("os.killpg") as kill:
            self.assertFalse(stop_record(record))
        record.terminate.assert_called_once()
        kill.assert_called_once()
        self.assertEqual(record.wait.call_args_list, [call(timeout=8), call(timeout=2)])

    def test_explicit_native_event_budget_and_independent_verified_readout(self):
        result = self.invoke("size-stop", extra=("--max-events-bytes", "131072"))
        self.assertEqual(result.returncode, 3, result.stderr)
        receipt = self.receipt()
        self.assertEqual(receipt["max_events_bytes"], 131072)
        self.assertEqual(receipt["reason"], "unexpected-end-reason")
        self.assertEqual(receipt["recording"]["reported_end_reason"], "size_limit")
        self.assertEqual(receipt["recording"]["verified_event_bytes"], "2048")
        self.assertEqual(receipt["recording"]["verified_events"], "1")
        self.assertEqual(receipt["recording"]["exit_code"], 0)
        self.assertEqual(receipt["read_status"], "completed")
        self.assertIn("131072", self.verbs()[1])
        self.assertNotIn("start_offset_ns", receipt)

    def test_native_refusal_is_not_a_zero_capture(self):
        result = self.invoke("record-refused", extra=("--max-events-bytes", "131072"))
        self.assertEqual(result.returncode, 3, result.stderr)
        recording = self.receipt()["recording"]
        self.assertFalse(recording["verified_finalized"])
        self.assertEqual(recording["exit_code"], 3)
        self.assertIsNone(recording["reported_end_reason"])
        self.assertIsNone(recording["verified_event_bytes"])
        self.assertIsNone(recording["verified_events"])
        self.assertEqual(self.storage(), ["preflight"])

    def test_budget_series_runs_abba_and_keeps_all_outcomes(self):
        result = self.invoke("budget-matrix", extra=(
            "--max-events-bytes", "131072", "--compare-max-events-bytes", "8388608"))
        self.assertEqual(result.returncode, 3, result.stderr)
        summary = json.loads((self.output / "budget-sweep.json").read_text())
        rows = summary["trials"]
        self.assertEqual([x["max_events_bytes"] for x in rows], [131072, 8388608, 8388608, 131072])
        self.assertEqual([x["status"] for x in rows], ["unproven", "contained", "contained", "unproven"])
        self.assertEqual([x["recording"]["reported_end_reason"] for x in rows],
                         ["size_limit", "duration", "duration", "size_limit"])
        for trial in rows:
            self.assertTrue((self.output / trial["trial"] / "workload-window.json").is_file())
        self.assertEqual(self.storage(), ["preflight"]+["read"]*4)
        budgets = [cmd[cmd.index("--max-events-bytes")+1] for cmd in self.verbs() if cmd[0] == "record"]
        self.assertEqual(budgets, ["131072", "8388608", "8388608", "131072"])

    def test_series_doctor_refusal_leaves_an_explicit_unrun_plan(self):
        result = self.invoke("refused", extra=(
            "--max-events-bytes", "131072", "--compare-max-events-bytes", "8388608"))
        self.assertEqual(result.returncode, 3, result.stderr)
        summary = json.loads((self.output / "budget-sweep.json").read_text())
        rows = summary["trials"]
        self.assertEqual([row["status"] for row in rows], ["unproven", "not-run", "not-run", "not-run"])
        self.assertEqual(rows[0]["reason"], "doctor-refused")
        self.assertEqual([x[0] for x in self.verbs()], ["doctor"])

    def test_invalid_budget_or_unbounded_series_never_starts_native_recording(self):
        for extra in (
            ("--max-events-bytes", "131071"),
            ("--max-events-bytes", "33554433"),
            ("--compare-max-events-bytes", "33554432"),
            ("--compare-max-events-bytes", "131072", "--duration", "16"),
        ):
            with self.subTest(extra=extra):
                result = self.invoke(extra=extra)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.output.exists())
                self.assertEqual(self.verbs(), [])

    def test_does_not_overwrite_existing_output(self):
        self.output.mkdir()
        sentinel = self.output / "owned"
        sentinel.write_text("unchanged")
        result = self.invoke()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(sentinel.read_text(), "unchanged")
        self.assertEqual(self.verbs(), [])


if __name__ == "__main__":
    unittest.main()
