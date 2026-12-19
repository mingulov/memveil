# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare bounded synthetic physical state, never a live security verdict."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from memveil_bin import resolve_memveil_bin

BIN = resolve_memveil_bin()
FIXTURES = Path(__file__).resolve().parents[2] / "examples" / "cleanup-050"
WORK = ["--workload", "state-demo", "--epoch", "1", "--input-class", "synthetic",
        "--completed-bytes", "1048576"]


def run(*words):
    return subprocess.run([BIN, "profile", *map(str, words)], capture_output=True,
                          text=True, check=False)


class RegionResidenceComparison(unittest.TestCase):
    def compare(self, name, *work):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "reference"
            saved = run("save", FIXTURES / "fast", "--output", profile, *WORK)
            self.assertEqual(saved.returncode, 0, saved.stderr)
            return run("compare", profile, FIXTURES / name, "--format", "json", *work)

    def test_one_sided_experiment_context_withholds_state_delta(self):
        result = self.compare("slow", *WORK, "--context", "kernel=6.11")
        self.assertEqual(result.returncode, 4, result.stderr)
        state = json.loads(result.stdout)["state_residence"]
        self.assertEqual(state["reason"], "context-missing")
        self.assertIsNone(state["delta"])
        self.assertIsNotNone(state["candidate"]["episode_history"])

    def test_exact_native_durations_for_matched_fast_and_slow(self):
        for name, union, tail in [("fast", "0", "0"), ("slow", "196608000000", "48000000")]:
            with self.subTest(candidate=name):
                result = self.compare(name, *WORK)
                # Residence is descriptive and cannot override the status
                # of the ordinary requested profile comparison metrics.
                self.assertEqual(result.returncode, 4, result.stderr)
                state = json.loads(result.stdout)["state_residence"]
                self.assertEqual(state["reason"], "compatible-model-observations")
                self.assertIsNone(state["policy_decision"])
                self.assertEqual(state["reference"]["episode_history"]["union_shared_byte_ns"],
                                 "393216000000")
                self.assertEqual(state["delta"]["union_shared_byte_ns"], union)
                self.assertEqual(state["delta"]["completed_p50_ns"], "0")
                self.assertEqual(state["delta"]["completed_p95_ns"], tail)
                self.assertEqual(state["delta"]["completed_max_ns"], tail)

    def test_missing_work_uncertain_marker_failure_or_gap_withhold_on_the_affected_scope(self):
        for name, work, reason, candidate_visible in [
                ("slow", WORK[:-2], "completed-units-not-declared", True),
                ("uncertain", WORK, "state-phase-uncertain", True),
                ("failure", WORK, "state-history-incomplete", True),
                ("gap", WORK, "state-detail-incomplete", False)]:
            with self.subTest(candidate=name, reason=reason):
                result = self.compare(name, *work)
                self.assertEqual(result.returncode, 4, result.stderr)
                state = json.loads(result.stdout)["state_residence"]
                self.assertEqual(state["reason"], reason)
                self.assertIsNone(state["delta"])
                self.assertIsNotNone(state["reference"]["episode_history"])
                self.assertEqual(state["candidate"]["episode_history"] is not None, candidate_visible)

    def test_open_acquisitions_do_not_enter_completed_duration_deltas(self):
        result = self.compare("pending", *WORK)
        self.assertEqual(result.returncode, 4, result.stderr)
        state = json.loads(result.stdout)["state_residence"]
        self.assertEqual(state["reason"], "compatible-model-observations")
        self.assertEqual(state["candidate"]["episode_history"]["open_acquired_bytes"], "4096")
        self.assertEqual(state["completed_duration_reason"], "open-acquired-censored")
        self.assertIsNone(state["delta"]["completed_p95_ns"])
        self.assertEqual(state["delta"]["open_acquired_bytes"], "4096")
        self.assertIsNotNone(state["delta"]["union_shared_byte_ns"])


if __name__ == "__main__":
    unittest.main()
