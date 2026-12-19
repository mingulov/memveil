# SPDX-License-Identifier: GPL-3.0-or-later
"""Operator comparison explanations against packaged synthetic examples."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "cli"))
from memveil_bin import resolve_memveil_bin

BIN = resolve_memveil_bin()
EX = ROOT / "examples" / "observations-compare"


class CompareExplanation(unittest.TestCase):
    def compare(self, right, fmt):
        return subprocess.run(
            [BIN, "compare", str(EX / "reference"), str(EX / right),
             "--left-role", "baseline", "--right-role", "candidate",
             "--left-workload", "synthetic-demo",
             "--right-workload", "synthetic-demo",
             "--left-epoch", "1", "--right-epoch", "1",
             "--metric", "pool-used-bytes", "--format", fmt, "--explain"],
            capture_output=True, text=True, check=False)

    def test_changed_is_one_observed_difference_not_a_regression(self):
        proc = self.compare("changed", "json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        output = json.loads(proc.stdout)
        self.assertEqual(output["explanation_format"], "comparison-explanation-v1")
        self.assertEqual(output["workload_provenance"], "caller-asserted")
        row, = output["rows"]
        self.assertEqual(row["interpretation"], "observed-change")
        self.assertEqual(row["delta"], "4096")
        self.assertIsNone(row["left_sample"]["synthetic"])
        self.assertTrue(row["left_sample"]["synthetic_declared"])
        self.assertEqual(row["left_sample"]["value"], "0")
        self.assertEqual(row["right_sample"]["value"], "4096")
        self.assertIn("repeat", row["next_step"].lower())
        self.assertIsNone(row["normalized"])
        self.assertIn("denominator", row["normalization_reason"].lower())
        self.assertIn("single", output["interpretation_limits"].lower())

    def test_missing_is_inconclusive_and_identifies_how_to_retry(self):
        proc = self.compare("missing", "json")
        self.assertEqual(proc.returncode, 4, proc.stderr)
        row, = json.loads(proc.stdout)["rows"]
        self.assertEqual(row["interpretation"], "inconclusive")
        self.assertIsNone(row["delta"])
        self.assertEqual(row["reason"], "metric-missing")
        self.assertIn("source", row["next_step"].lower())
        self.assertIn("metric", row["next_step"].lower())
        text = self.compare("missing", "text")
        self.assertEqual(text.returncode, 4, text.stderr)
        self.assertIn("inconclusive", text.stdout)
        self.assertIn("metric-missing", text.stdout)
        self.assertIn("source", text.stdout.lower())

    def test_unchanged_is_not_proof_of_safety(self):
        proc = self.compare("reference", "json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        output = json.loads(proc.stdout)
        self.assertEqual(output["rows"][0]["interpretation"], "no-observed-change")
        self.assertIn("not", output["interpretation_limits"].lower())


if __name__ == "__main__":
    unittest.main()
