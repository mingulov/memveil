# SPDX-License-Identifier: GPL-3.0-or-later
"""CLI fail-closed checks for explicitly scoped cleanup, without hardware."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "cli"))
from memveil_bin import resolve_memveil_bin

BIN = resolve_memveil_bin()
EX = ROOT / "examples"


class CleanupPolicy(unittest.TestCase):
    def run_cleanup(self, capture, *extra):
        return subprocess.run(
            [BIN, "profile", "cleanup", str(capture), "--expect", "temporary-private",
             "--deadline", "10ms", "--format", "json", *extra],
            capture_output=True, text=True, check=False)

    def test_ordinary_trace_is_explicitly_inconclusive_never_a_pass(self):
        proc = self.run_cleanup(EX / "lifecycle-copy", "--strict")
        self.assertEqual(proc.returncode, 4, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["format"], "cleanup-policy-v1")
        self.assertEqual(doc["decision"], "inconclusive")
        self.assertEqual(doc["reason"], "no-qualified-live-region-source")
        self.assertIsNone(doc["summary"])
        self.assertFalse(doc["synthetic_declared"])
        self.assertIsNone(doc["synthetic"])

    def test_unqualified_synthetic_is_not_mislabeled_as_evidence(self):
        proc = self.run_cleanup(EX / "tdx-interfaces", "--strict")
        self.assertEqual(proc.returncode, 4, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["decision"], "inconclusive")
        self.assertTrue(doc["synthetic_declared"])
        self.assertIsNone(doc["synthetic"])
        self.assertIsNone(doc["summary"])

    def test_explicit_expectation_and_deadline_are_required(self):
        for flags in ([], ["--expect", "temporary-private"], ["--deadline", "10ms"]):
            result = subprocess.run([BIN, "profile", "cleanup", str(EX / "tdx-interfaces"),
                                     *flags], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")

    def test_corrupted_capture_refuses_without_a_policy_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp) / "broken"
            shutil.copytree(EX / "tdx-interfaces", capture)
            with (capture / "events.ndjson").open("ab") as out:
                out.write(b"tamper\n")
            result = self.run_cleanup(capture, "--strict")
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
