# SPDX-License-Identifier: GPL-3.0-or-later
"""Copy comparisons retain observations and withhold unsupported normalization."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "cli"))
from memveil_bin import resolve_memveil_bin

BIN = resolve_memveil_bin()
EX = ROOT / "examples" / "observations-compare"


class CopyProfile(unittest.TestCase):
    def test_declared_driver_change_withholds_phase_deltas_and_ratios(self):
        fixtures = ROOT / "examples" / "copy-profile-050"
        with tempfile.TemporaryDirectory() as tmp:
            ref = Path(tmp) / "reference"
            common = ["--workload", "trial", "--epoch", "1", "--completed-bytes", "4096",
                      "--input-class", "generated", "--context", "kernel=6.11",
                      "--context", "runtime=1", "--context", "device=disk",
                      "--context", "settings=4k", "--context", "concurrency=1",
                      "--context", "background=quiet"]
            save = subprocess.run([BIN, "profile", "save", fixtures / "baseline", "--output",
                                   ref, *common, "--context", "driver=a"], capture_output=True)
            self.assertEqual(save.returncode, 0, save.stderr)
            command = [BIN, "profile", "compare", ref, fixtures / "changed", *common,
                       "--context", "driver=b"]
            result = subprocess.run([*command, "--format", "json"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 4, result.stderr)
            copy = json.loads(result.stdout)["copy_activity"]
            self.assertIsNotNone(copy["reference"]["capture"]["retained"])
            self.assertEqual(copy["reference"]["completion_uncertainty_ns"], "0")
            for phase in ("readiness_comparison", "post_comparison"):
                self.assertEqual(copy[phase]["reason"], "context-mismatch")
                self.assertIsNone(copy[phase]["delta_bytes"])
                self.assertIsNone(copy[phase]["normalized"])
            text = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(text.returncode, 4, text.stderr)
            self.assertIn("context-mismatch", text.stdout)
            self.assertNotIn("exact rationals", text.stdout)

    def test_equal_declared_rate_does_not_hide_changed_raw_copy_total(self):
        fixtures = ROOT / "examples" / "copy-profile-050"
        with tempfile.TemporaryDirectory() as tmp:
            ref = Path(tmp) / "reference"
            common = ["--workload", "synthetic-copy", "--epoch", "1",
                      "--input-class", "generated-file"]
            save = subprocess.run(
                [BIN, "profile", "save", str(fixtures / "baseline"), "--output", str(ref),
                 *common, "--completed-bytes", "1048576"], capture_output=True, text=True)
            self.assertEqual(save.returncode, 0, save.stderr)

            def compare(name, extra=()):
                return subprocess.run(
                    [BIN, "profile", "compare", str(ref), str(fixtures / name),
                     *common, "--format", "json", *extra], capture_output=True, text=True)

            result = compare("changed", ["--completed-bytes", "2097152"])
            self.assertEqual(result.returncode, 0, result.stderr)
            row = json.loads(result.stdout)["copy_activity"]["readiness_comparison"]
            self.assertEqual(row["reason"], "compatible")
            self.assertEqual(row["delta_bytes"]["original_to_bounce_bytes"], "4096")
            ratio = row["normalized"]
            self.assertEqual(ratio["provenance"], "caller-asserted-denominator")
            self.assertEqual(int(ratio["reference"]["numerator"]) * int(ratio["candidate"]["denominator"]),
                             int(ratio["candidate"]["numerator"]) * int(ratio["reference"]["denominator"]))

            missing = compare("changed")
            self.assertEqual(missing.returncode, 0, missing.stderr)
            missing_row = json.loads(missing.stdout)["copy_activity"]["readiness_comparison"]
            self.assertEqual(missing_row["delta_bytes"]["original_to_bounce_bytes"], "4096")
            self.assertIsNone(missing_row["normalized"])
            self.assertEqual(missing_row["normalization_reason"], "completed-bytes-not-declared")

            for case, reason in (("mismatch", "copy-source-mismatch"),
                                 ("partial", "copy-coverage-incomplete")):
                refused = compare(case, ["--completed-bytes", "1048576"])
                self.assertEqual(refused.returncode, 4, refused.stderr)
                block = json.loads(refused.stdout)["copy_activity"]
                row = block["readiness_comparison"]
                self.assertEqual(row["reason"], reason)
                self.assertIsNone(row["normalized"])
                self.assertIsNone(row["delta_bytes"])
                self.assertIsNotNone(block["candidate"]["capture"]["retained"])

    def test_incomplete_followup_retains_readiness_but_returns_partial(self):
        fixtures = ROOT / "examples" / "copy-profile-050"
        with tempfile.TemporaryDirectory() as tmp:
            ref = Path(tmp) / "reference"
            common = ["--workload", "synthetic-copy", "--epoch", "1",
                      "--input-class", "generated-file"]
            save = subprocess.run(
                [BIN, "profile", "save", str(fixtures / "baseline"), "--output", str(ref),
                 *common], capture_output=True, text=True)
            self.assertEqual(save.returncode, 0, save.stderr)
            result = subprocess.run(
                [BIN, "profile", "compare", str(ref), str(fixtures / "short"),
                 *common, "--format", "json"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 4, result.stderr)
            copies = json.loads(result.stdout)["copy_activity"]
            self.assertEqual(copies["readiness_comparison"]["reason"], "compatible")
            self.assertIsNotNone(copies["readiness_comparison"]["delta_bytes"])
            self.assertEqual(copies["post_comparison"]["reason"], "copy-follow-up-incomplete")
            self.assertIsNone(copies["post_comparison"]["delta_bytes"])

    def test_absent_copy_source_never_becomes_zero_or_normalized(self):
        with tempfile.TemporaryDirectory() as tmp:
            ref = Path(tmp) / "reference"
            save = subprocess.run(
                [BIN, "profile", "save", str(EX / "reference"), "--output", str(ref),
                 "--workload", "synthetic-demo", "--epoch", "1",
                 "--completed-bytes", "1048576", "--input-class", "generated"],
                capture_output=True, text=True, check=False)
            self.assertEqual(save.returncode, 0, save.stderr)
            compare = subprocess.run(
                [BIN, "profile", "compare", str(ref), str(EX / "changed"),
                 "--workload", "synthetic-demo", "--epoch", "1",
                 "--completed-bytes", "1048576", "--input-class", "generated",
                 "--metric", "pool-used-bytes", "--format", "json"],
                capture_output=True, text=True, check=False)
            self.assertEqual(compare.returncode, 0, compare.stderr)
            copies = json.loads(compare.stdout)["copy_activity"]
            self.assertEqual(copies["scope"], "guest-wide")
            self.assertIsNone(copies["reference"]["capture"]["retained"])
            phase = copies["readiness_comparison"]
            self.assertNotEqual(phase["reason"], "compatible")
            self.assertIsNone(phase["normalized"])


if __name__ == "__main__":
    unittest.main()
