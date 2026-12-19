# SPDX-License-Identifier: GPL-3.0-or-later
"""Standalone reference workflow; packaged examples are explicitly synthetic."""
import json
import os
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
EX = ROOT / "examples" / "observations-compare"


class ReferenceWorkflow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.capture = self.root / "source"
        self.ref = self.root / "reference"
        shutil.copytree(EX / "reference", self.capture)

    def save(self):
        return subprocess.run(
            [BIN, "profile", "save", str(self.capture), "--output", str(self.ref),
             "--workload", "synthetic-demo", "--epoch", "1"],
            capture_output=True, text=True, check=False)

    def compare(self, candidate="changed", workload="synthetic-demo"):
        return subprocess.run(
            [BIN, "profile", "compare", str(self.ref), str(EX / candidate),
             "--workload", workload, "--epoch", "1", "--metric", "pool-used-bytes",
             "--format", "json"], capture_output=True, text=True, check=False)

    def test_reference_is_portable_and_compare_reports_observed_change(self):
        saved = self.save()
        self.assertEqual(saved.returncode, 0, saved.stderr)
        meta = json.loads((self.ref / "reference.json").read_text())
        self.assertEqual(meta["format"], "memveil-reference-v1")
        self.assertEqual(meta["workload_provenance"], "caller-asserted")
        self.assertIsNone(meta["synthetic"])
        self.assertTrue(meta["synthetic_declared"])
        self.assertEqual(meta["synthetic_provenance"], "unbound-declaration")
        observation = meta["observations"][0]
        self.assertIn("source_status", observation)
        self.assertIn("baseline_quality", observation)
        self.assertIn("terminal_settled", observation)
        self.assertNotIn(str(self.root), json.dumps(meta))
        shutil.rmtree(self.capture)
        result = self.compare()
        self.assertEqual(result.returncode, 0, result.stderr)
        row, = json.loads(result.stdout)["rows"]
        self.assertEqual(row["interpretation"], "observed-change")
        self.assertEqual(row["delta"], "4096")

    def test_workload_path_is_not_persisted(self):
        result = subprocess.run(
            [BIN, "profile", "save", str(self.capture), "--output", str(self.ref),
             "--workload", "/private/workload", "--epoch", "1"],
            capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.ref.exists())

    def test_source_symlink_is_refused_before_creating_reference(self):
        target = self.root / "elsewhere"
        shutil.move(self.capture / "events.ndjson", target)
        (self.capture / "events.ndjson").symlink_to(target)
        result = self.save()
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.ref.exists())

    def test_source_hardlink_is_refused_before_creating_reference(self):
        os.link(self.capture / "events.ndjson", self.root / "shared-events")
        result = self.save()
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.ref.exists())

    def test_reference_symlink_is_refused(self):
        self.assertEqual(self.save().returncode, 0)
        target = self.root / "elsewhere"
        shutil.move(self.ref / "events.ndjson", target)
        (self.ref / "events.ndjson").symlink_to(target)
        result = self.compare()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")

    def test_changed_index_value_is_not_trusted(self):
        self.assertEqual(self.save().returncode, 0)
        index = self.ref / "reference.json"
        data = json.loads(index.read_text())
        data["observations"][0]["value"] = "999999"
        index.write_text(json.dumps(data))
        result = self.compare()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")

    def test_completed_bytes_are_explicitly_caller_declared(self):
        saved = subprocess.run(
            [BIN, "profile", "save", str(self.capture), "--output", str(self.ref),
             "--workload", "synthetic-demo", "--epoch", "1",
             "--completed-bytes", "1048576"], capture_output=True, text=True, check=False)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        meta = json.loads((self.ref / "reference.json").read_text())
        self.assertEqual(meta["completed_bytes"], "1048576")
        self.assertEqual(meta["completed_bytes_provenance"], "caller-asserted")
        proc = subprocess.run(
            [BIN, "profile", "compare", str(self.ref), str(EX / "changed"),
             "--workload", "synthetic-demo", "--epoch", "1",
             "--completed-bytes", "1048576", "--metric", "pool-used-bytes",
             "--format", "json"], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["declared_work"]["reference_bytes"], "1048576")
        self.assertEqual(doc["declared_work"]["candidate_bytes"], "1048576")
        self.assertEqual(doc["declared_work"]["provenance"], "caller-asserted")
        self.assertIsNone(doc["rows"][0]["normalized"])

    def test_declared_input_class_and_varied_factor_remain_context_not_identity(self):
        saved = subprocess.run(
            [BIN, "profile", "save", str(self.capture), "--output", str(self.ref),
             "--workload", "synthetic-demo", "--epoch", "1",
             "--completed-bytes", "1048576", "--input-class", "generated-file"],
            capture_output=True, text=True, check=False)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        meta = json.loads((self.ref / "reference.json").read_text())
        self.assertEqual(meta["input_class"], "generated-file")
        self.assertEqual(meta["input_class_provenance"], "caller-asserted")
        proc = subprocess.run(
            [BIN, "profile", "compare", str(self.ref), str(EX / "changed"),
             "--workload", "synthetic-demo", "--epoch", "1",
             "--completed-bytes", "1048576", "--input-class", "other-class",
             "--vary", "block-size", "--metric", "pool-used-bytes", "--format", "json"],
            capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["declared_work"]["reference_input_class"], "generated-file")
        self.assertEqual(doc["declared_work"]["candidate_input_class"], "other-class")
        self.assertEqual(doc["declared_work"]["varied_factor"], "block-size")
        self.assertIsNone(doc["rows"][0]["normalized"])

    def test_zero_and_noncanonical_completed_bytes_are_refused(self):
        for value in ("0", "01", "-1", "18446744073709551616"):
            result = subprocess.run(
                [BIN, "profile", "save", str(self.capture), "--output", str(self.ref),
                 "--workload", "synthetic-demo", "--epoch", "1",
                 "--completed-bytes", value], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2, value)
            self.assertFalse(self.ref.exists())

    def test_existing_reference_is_not_overwritten(self):
        self.assertEqual(self.save().returncode, 0)
        original = (self.ref / "reference.json").read_bytes()
        result = self.save()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.ref / "reference.json").read_bytes(), original)

    def test_tampered_capture_refused_without_numeric_output(self):
        self.assertEqual(self.save().returncode, 0)
        with (self.ref / "events.ndjson").open("ab") as out:
            out.write(b"tamper\n")
        result = self.compare()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")

    def test_replacing_with_another_valid_capture_refuses_stale_reference(self):
        self.assertEqual(self.save().returncode, 0)
        for name in ("session.json", "events.ndjson"):
            shutil.copyfile(EX / "changed" / name, self.ref / name)
        result = self.compare()
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")

    def test_changed_workload_refuses_comparison(self):
        self.assertEqual(self.save().returncode, 0)
        result = self.compare(workload="different-workload")
        self.assertEqual(result.returncode, 4)
        row, = json.loads(result.stdout)["rows"]
        self.assertEqual(row["interpretation"], "inconclusive")
        self.assertEqual(row["reason"], "workload-mismatch")
        self.assertIsNone(row["delta"])


if __name__ == "__main__":
    unittest.main()
