# SPDX-License-Identifier: GPL-3.0-or-later
"""Bound an external, owned mapping control to a native snapshot."""
import copy
import mmap
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[2] / "examples/ordinary-observations/snapshot-control.py"
MAPPING = "mapping-inventory-scan"
TAXONOMY = {"mmio-entries": "0", "dax-devices": "2"}
N = 1_000_000_000


def native():
    sample = {"sample_id": "mapping-sweep-count", "source_id": MAPPING, "scope": "guest-view",
              "units": "count", "atomicity": "interval", "counts": TAXONOMY,
              "start_time": str(3*N+15), "end_time": str(3*N+23)}
    session = {"session_id": "native", "synthetic": False,
               "capture": {"mode": "live", "finalized": True, "end_reason": "duration",
                           "window": {"start_ns": "100", "end_ns": str(3*N+100)}},
               "exposure": {"baseline_samples": [sample]}}
    row = {**{k: sample[k] for k in ("source_id", "scope", "units", "atomicity", "counts")},
           "start_ns": sample["start_time"], "end_ns": sample["end_time"]}
    report = {"session_id": "native", "synthetic": False,
              "integrity": {"status": "verified", "commitment": "verified", "verified_events": "34"},
              "quality": {"terminal": {"status": "partial"}},
              "observations": {"samples": [row], "sources": [
                  {"source_id": MAPPING, "status": "partial",
                   "start_ns": row["start_ns"], "end_ns": str(3*N+24)}]}}
    phases = [
        ("processed", 105, 107, (True, True)),
        ("first-view-closed", 108, 110, (True, True)),
        ("early-last-view-closed", 111, 115, (False, True)),
        ("after-capture", 3*N+100, 3*N+101, (False, True)),
        ("late-last-view-closed", 3*N+103, 3*N+110, (False, False)),
    ]
    return session, report, ("native", 95), phases, 3


class NativeSnapshotControl(unittest.TestCase):
    def test_waits_two_minutes_for_ready_and_not_for_a_dead_recorder(self):
        module = runpy.run_path(str(SCRIPT))
        wait = module["await_ready"]
        clock = [0]
        def after(seconds, ends=None):
            """What the helper gets when ready comes, or the recorder ends, that late."""
            clock[0] = 0
            record = Mock(poll=lambda: 3 if ends is not None and clock[0] >= ends * N else None)
            def ready(_path):
                return ("id", 1) if clock[0] >= seconds * N else None
            with patch.dict(wait.__globals__, now=lambda: clock[0], read_ready=ready), \
                    patch("time.sleep", lambda _s: clock.__setitem__(0, clock[0] + N)):
                try:
                    return wait(record, "unused")
                except ValueError:
                    return None
        self.assertEqual(after(100)[0], ("id", 1))
        self.assertIsNone(after(130))
        self.assertLess(clock[0], 125 * N)
        self.assertIsNone(after(100, ends=5))
        self.assertLess(clock[0], 10 * N)

    def setUp(self):
        self.assertTrue(SCRIPT.is_file(), "the opt-in snapshot boundary control is missing")
        self.module = runpy.run_path(str(SCRIPT))

    def test_partial_snapshot_can_bind_timing_but_not_own_the_mark(self):
        result = self.module["confirm"](*native())
        summary = result["native_snapshot"]
        self.assertEqual(summary["sweep_from_attach_ns"], [3*N-85, 3*N-77])
        self.assertEqual(summary["source_status"], "partial")
        self.assertEqual(summary["counts"]["mmio-entries"], "0")
        self.assertIsNone(summary["counts"]["pci-devices"])
        self.assertEqual(result["external_owner_control"]["phases"][2]["marks"], [False, True])

    def test_requires_matching_live_duration_seal_and_unique_bound_snapshot(self):
        for case in ("unbound", "stopped", "synthetic", "other-run", "missing-id",
                     "report-other-run", "duplicate-sample", "other-timestamp", "other-count",
                     "unavailable", "duplicate-source"):
            with self.subTest(case=case):
                session, report, ready, phases, duration = copy.deepcopy(native())
                samples = session["exposure"]["baseline_samples"]
                observations = report["observations"]
                if case == "unbound":
                    report["integrity"]["commitment"] = "absent"
                elif case == "stopped":
                    session["capture"]["end_reason"] = "signal"
                elif case == "synthetic":
                    session["synthetic"] = True
                elif case == "other-run":
                    ready = ("other", 95)
                elif case == "report-other-run":
                    report["session_id"] = "other"
                elif case == "missing-id":
                    samples[0]["sample_id"] = "other"
                elif case == "duplicate-sample":
                    samples.append(dict(samples[0]))
                elif case == "other-timestamp":
                    observations["samples"][0]["end_ns"] = str(3*N+24)
                elif case == "other-count":
                    observations["samples"][0]["counts"] = {**TAXONOMY, "mmio-entries": "1"}
                elif case == "unavailable":
                    observations["sources"][0]["status"] = "unavailable"
                else:
                    observations["sources"].append(dict(observations["sources"][0]))
                with self.assertRaises((ValueError, KeyError)):
                    self.module["confirm"](session, report, ready, phases, duration)

    def test_a_late_readiness_moves_the_duration_cutoff(self):
        session, report, ready, phases, duration = native()
        low, high, end = map(str, (3*N+210, 3*N+225, 3*N+240))
        session["capture"]["window"]["end_ns"] = end
        session["exposure"]["baseline_samples"][0].update(start_time=low, end_time=high)
        observations = report["observations"]
        observations["samples"][0].update(start_ns=low, end_ns=high)
        observations["sources"][0].update(start_ns=low, end_ns=str(3*N+226))
        phases[2] = ("early-last-view-closed", 111, 3*N+150, (False, True))
        phases[3] = ("after-capture", 3*N+241, 3*N+246, (False, True))
        phases[4] = ("late-last-view-closed", 3*N+247, 3*N+251, (False, False))
        confirm = self.module["confirm"]
        # The close is past attach plus duration, but not past readiness plus duration.
        with self.assertRaises(ValueError):
            confirm(session, report, ready, phases, duration)
        confirm(session, report, ready, phases, duration, 200)
        with self.assertRaises(ValueError):
            confirm(session, report, ready, phases, duration, 150)

    def test_rejects_wrong_polarity_missing_phase_and_exact_half_open_boundaries(self):
        for case in ("startup", "same-sweep-start", "nominal-cutoff-after-shifted-sweep",
                     "early-post-capture", "wrong-marks", "missing-phase"):
            with self.subTest(case=case):
                session, report, ready, phases, duration = copy.deepcopy(native())
                if case == "startup":
                    phases[0] = ("processed", 99, 107, (True, True))
                elif case == "same-sweep-start":
                    phases[2] = ("early-last-view-closed", 111, 3*N+15, (False, True))
                elif case == "nominal-cutoff-after-shifted-sweep":
                    # Move the sweep into the close tail. Its wider final window
                    # must not make an early mark at the exact deadline active.
                    low, high, end = map(str, (3*N+110, 3*N+125, 3*N+140))
                    win = session["capture"]["window"]
                    win["end_ns"] = end
                    session["exposure"]["baseline_samples"][0].update(start_time=low, end_time=high)
                    obs = report["observations"]
                    obs["samples"][0].update(start_ns=low, end_ns=high)
                    obs["sources"][0].update(start_ns=low, end_ns=str(3*N+126))
                    phases[2] = ("early-last-view-closed", 111, 3*N+100, (False, True))
                    phases[3] = ("after-capture", 3*N+141, 3*N+146, (False, True))
                    phases[4] = ("late-last-view-closed", 3*N+147, 3*N+151, (False, False))
                elif case == "early-post-capture":
                    phases[3] = ("after-capture", 3*N+99, 3*N+101, (False, True))
                elif case == "wrong-marks":
                    phases[2] = ("early-last-view-closed", 111, 115, (False, False))
                else:
                    phases.pop(0)
                with self.assertRaises(ValueError):
                    self.module["confirm"](session, report, ready, phases, duration)

    @unittest.skipUnless(sys.version_info[:2] >= (3, 13), "trackfd=False requires Python 3.13")
    def test_closing_one_issuance_does_not_close_the_other_on_same_owned_extent(self):
        with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
            path = Path(work) / "generated"
            data = b"x"*mmap.PAGESIZE
            path.write_bytes(data)
            observer = stack.enter_context(path.open("rb"))
            begin = self.module["map_issuance"]
            seen = self.module["mark_present"]
            position = (2*len(data), 3*len(data))
            views = [begin(path, stack, data, p) for p in position]
            marks = lambda: tuple(seen(observer.fileno(), p) for p in position)
            self.assertEqual(marks(), (True, True))
            views[0][0].close()
            views[1][1].close()
            self.assertEqual(marks(), (True, True))
            views[0][1].close()
            self.assertEqual(marks(), (False, True))
            views[1][0].close()
            self.assertEqual(marks(), (False, False))


if __name__ == "__main__":
    unittest.main()
