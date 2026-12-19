# SPDX-License-Identifier: GPL-3.0-or-later
"""Checked replay of synthetic DMA-BUF events and an independent completion marker."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "cli"))
sys.path.insert(0, str(ROOT / "tests" / "fuzz"))
from memveil_bin import resolve_memveil_bin
from report_oracle import canonical_commitment_v4

BIN = resolve_memveil_bin()
EXAMPLE = ROOT / "examples" / "ordinary-buffers-synthetic"


class BufferHandoff(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.capture = Path(tmp.name)
        shutil.copy(EXAMPLE / "events.ndjson", self.capture)
        self.session = json.loads((EXAMPLE / "session.json").read_text())
        self.assertTrue(self.session["synthetic"])
        self.session["schema_version"] = "0.3.4"
        self.session["capture"]["commitment"]["version"] = "4"
        self.session["workload_boundary"] = {
            "version": "1", "clock": "guest_monotonic_active", "supplier": "local-controller",
            "readiness_ns": "4100000000", "active_end_ns": "4800000000",
            "requested_follow_up_ns": "100000000", "rejected": False,
            "receipt": {"completion_earliest_ns": "4400000000",
                        "completion_latest_ns": "4420000000", "received_ns": "4420000000"},
        }

    def write(self, seal=True):
        if seal:
            canonical = canonical_commitment_v4(self.session)
            self.session["capture"]["commitment"]["sealed_sha256"] = hashlib.sha256(
                canonical.encode("utf-8")).hexdigest()
        (self.capture / "session.json").write_text(json.dumps(self.session) + "\n")

    def assess(self, fmt="json", expected=0):
        proc = subprocess.run([BIN, "report", "--assessment", "--format", fmt, str(self.capture)],
                              text=True, capture_output=True)
        self.assertEqual(proc.returncode, expected, proc.stderr)
        return proc.stdout

    def handoff(self):
        doc = json.loads(self.assess())
        self.assertTrue(doc["capture"]["synthetic_declared"])
        return {r["question"]: r for r in doc["questions"]}["dma-buf-handoff"]

    def test_straddling_buffer_has_bounded_final_release_delay(self):
        # Export [4123,4128], completion [4400,4420], release [4603,4613] ms.
        self.write()
        row = self.handoff()
        self.assertEqual(row["outcome"], "observed")
        self.assertEqual(row["scope"], "guest-wide.retained-dma-buf-pairs")
        self.assertEqual(row["observations"], {
            "pairs-spanning-completion": "1",
            "longest-release-delay-lower-ns": "183000000",
            "longest-release-delay-upper-ns": "213000000",
        })
        text = self.assess("text")
        for term in ("dma-buf-handoff", "183000000", "213000000", "physical state"):
            self.assertIn(term, text)

    def test_short_follow_up_excludes_release_from_terminal_drain(self):
        self.session["workload_boundary"]["active_end_ns"] = "4500000000"
        self.write()
        row = self.handoff()
        self.assertEqual(row["outcome"], "unknown")
        self.assertFalse(row["observations"])

    def test_missing_receipt_withholds_observation(self):
        self.session["workload_boundary"]["receipt"] = None
        self.write()
        self.assertEqual(self.handoff()["outcome"], "unknown")

    def test_degraded_source_cannot_prove_a_single_generation(self):
        quality = self.session["exposure"]["sources"][0]["quality"]
        for channel in ("detail", "terminal"):
            with self.subTest(channel=channel):
                saved = quality[channel]
                quality[channel] = {"status": "partial", "loss_count": "1"}
                self.write()
                self.assertEqual(self.handoff()["outcome"], "unknown")
                quality[channel] = saved

    def test_changed_marker_rejects_all_assessment_output(self):
        self.write()
        self.session["workload_boundary"]["receipt"]["completion_earliest_ns"] = "4400000001"
        self.write(seal=False)
        self.assertEqual(self.assess(expected=2), "")
