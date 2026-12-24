# SPDX-License-Identifier: GPL-3.0-or-later
"""Native report and assessment consume one authored directional copy cap."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "cli"))
sys.path.insert(0, str(ROOT / "tests" / "support"))
from memveil_bin import resolve_memveil_bin
from seal import commit

BIN = resolve_memveil_bin()
EX = ROOT / "examples" / "copy-profile-050"
POLICY = EX / "policy.json"
RULE = json.loads(POLICY.read_text())
CANONICAL = runpy.run_path(str(ROOT / "tests/fuzz/report_oracle.py"))["canonical_commitment_v4"]


class CopyPolicy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def report(self, capture, code, rule=None, *, assessment=False, strict=True,
               fmt="json", extra=()):
        policy = POLICY
        if rule is not None:
            policy = self.tmp / "rule.json"
            policy.write_text(rule if isinstance(rule, str) else json.dumps(rule))
        cmd = [BIN, "report", capture, "--policy", policy, "--format", fmt, *extra]
        if assessment:
            cmd.append("--assessment")
        if strict:
            cmd.append("--strict")
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(result.returncode, code, (result.stderr, result.stdout[-800:]))
        if code == 2:
            self.assertEqual(result.stdout, "")
            return
        if fmt != "json":
            return result.stdout
        doc = json.loads(result.stdout)
        if assessment:
            rule = doc["policy"]["rules"][0]
            self.assertEqual(rule["result"], doc["policy"]["overall"])
        else:
            rule = doc.get("ordinary", doc)["policy_results"][0]
        self.assertEqual(rule["scope_id"], "guest-wide")
        return rule

    def capture(self, amount, *, partial=True, reverse=False, unbound=False,
                simulated_live_hooks=None, repeat=1):
        source = EX / ("partial" if partial else "baseline")
        session = json.loads((source / "session.json").read_text())
        capture = session["capture"]
        if unbound:
            del capture["copy_capability_binding"]
        row = json.loads((source / "events.ndjson").read_text())
        if simulated_live_hooks is not None:
            # Generated replay input only. No live source or hardware is exercised.
            session["synthetic"] = False
            capture["mode"] = "live"
            row["source"]["backend"] = "tracing"
            session["capabilities"]["copy_bytes"].update(
                status="partial", hooks=simulated_live_hooks)
        row["data"]["bytes"] = str(amount)
        if reverse:
            row["data"]["direction"] = "bounce_to_original"
        event = b"".join((json.dumps(dict(row, seq=str(i)), separators=(",", ":")) + "\n")
                         .encode() for i in range(repeat))
        capture["integrity"].update(line_count=str(repeat), last_seq=str(repeat - 1))
        capture["integrity"]["kinds"]["copy"] = str(repeat)
        capture["integrity"].update(events_bytes=str(len(event)),
                                    events_sha256=hashlib.sha256(event).hexdigest())
        capture["commitment"]["sealed_sha256"] = hashlib.sha256(CANONICAL(session).encode()).hexdigest()
        path = Path(tempfile.mkdtemp(dir=self.tmp))
        (path / "events.ndjson").write_bytes(event)
        (path / "session.json").write_text(json.dumps(session))
        return path

    def test_schema_and_reader_boundaries(self):
        schema = json.loads((ROOT / "schemas/policy-v0.3.0.schema.json").read_text())
        self.assertEqual(set(schema["required"]), set(RULE))
        self.assertFalse(schema["additionalProperties"])
        for n, code in (("0", 5), ("18446744073709551615", 0)):
            self.report(EX / "changed", code, dict(RULE, rule_id="a" * 64, max_bytes=n))
        self.report(EX / "changed", 2, " " * (1 << 20) + POLICY.read_text())

    def test_stop_contradictions_never_support_conformity(self):
        for key, value in (("busy_at_drain", True), ("drain_completed", False),
                           ("submit_after_drain", True), ("counters_valid", False),
                           ("in_flight_at_close", "5"), ("elapsed_ms", "6000")):
            with self.subTest(key=key):
                path = self.capture(4096, partial=False)
                file = path / "session.json"
                session = json.loads(file.read_text())
                session["stop"][key] = value
                session["capture"]["commitment"]["sealed_sha256"] = hashlib.sha256(
                    CANONICAL(session).encode()).hexdigest()
                file.write_text(json.dumps(session))
                self.assertEqual(self.report(path, 4)["result"], "inconclusive")
                self.assertEqual(self.report(path, 5, dict(RULE, max_bytes="1"))["result"],
                                 "violates")

    def test_shipped_policy_and_renderers(self):
        for assessment in (False, True):
            hit = self.report(EX / "changed", 5, assessment=assessment)
            self.assertEqual(hit["result"], "violates")
            for value in ("8192", "4096", "original_to_bounce", "synthetic"):
                self.assertIn(value, hit["reason"])
            self.assertEqual(self.report(EX / "baseline", 0, assessment=assessment)["result"],
                             "conforms")
            self.assertEqual(self.report(EX / "changed", 0, strict=False,
                                         assessment=assessment), hit)
        for fmt in ("text", "markdown"):
            text = self.report(EX / "changed", 5, fmt=fmt)
            for value in ("violates", "8192", "4096"):
                self.assertIn(value, text)

    def test_qualified_overage_survives_loss_but_under_limit_needs_completeness(self):
        rule = dict(RULE, max_bytes="65536")
        for amount, partial, code, outcome in (
                (81920, True, 5, "violates"), (40960, True, 4, "inconclusive"),
                (65536, True, 4, "inconclusive"), (65536, False, 0, "conforms"),
                (40960, False, 0, "conforms"), (81920, False, 5, "violates")):
            result = self.report(self.capture(amount, partial=partial), code, rule)
            self.assertEqual(result["result"], outcome)
            self.assertIn(str(amount), result["reason"])
            if partial:
                self.assertIn("lower bound", result["reason"])

    def test_repeated_copy_work_is_summed_exactly_above_the_cap_width(self):
        path = self.capture(1 << 63, repeat=2)
        rule = dict(RULE, max_bytes=str((1 << 64) - 1))
        hit = self.report(path, 5, rule)
        self.assertIn(str(1 << 64), hit["reason"])

    def test_simulated_live_partial_descriptor_requires_both_hooks(self):
        hooks = ["fentry:swiotlb_bounce", "fexit:swiotlb_bounce"]
        rule = dict(RULE, provenance="live", max_bytes="65536")
        valid = self.capture(81920, simulated_live_hooks=hooks)
        self.assertEqual(self.report(valid, 5, rule, assessment=True)["result"], "violates")
        for path in (self.capture(81920, simulated_live_hooks=hooks[:1]),
                     self.capture(81920, simulated_live_hooks=hooks[::-1]),
                     self.capture(40960, partial=False, simulated_live_hooks=hooks)):
            result = self.report(path, 4, rule, assessment=True)
            self.assertEqual(result["result"], "inconclusive")
            self.assertIn("copy", result["next_check"])
            self.assertNotIn("source-quality", result["next_check"])

    def test_matching_direction_and_source_are_required(self):
        reverse = dict(RULE, direction="bounce_to_original")
        capture = self.capture(81920, reverse=True)
        self.assertEqual(self.report(capture, 5, reverse)["result"], "violates")
        for path, rule in (
                (capture, RULE), (EX / "changed", reverse), (EX / "zero", RULE),
                (EX / "mismatch", RULE), (EX / "changed", dict(RULE, profile_id="another")),
                (EX / "changed", dict(RULE, provenance="live")),
                (self.capture(81920, unbound=True), RULE)):
            self.assertEqual(self.report(path, 4, rule)["result"], "inconclusive")

    def test_no_result_on_invalid_policy_or_broken_seal(self):
        bad = [dict(RULE, max_bytes=n) for n in ("", "01", "-1", "18446744073709551616",
                                                  "4.0", "1e2", 4096, None)]
        for field, value in (("subject_scope", "device"), ("window", "phase"),
                             ("direction", "out"), ("profile_id", "*"), ("provenance", "any"),
                             ("rule_id", "x" * 65), ("limit", {"max": "0"}), ("rules", [])):
            bad.append(dict(RULE, **{field: value}))
        bad.extend({k: v for k, v in RULE.items() if k != key} for key in RULE)
        bad.append('{"direction":"bounce_to_original",' + POLICY.read_text()[1:])
        for rule in bad:
            self.report(EX / "changed", 2, rule)
        capture = self.capture(81920)
        (capture / "events.ndjson").write_bytes((capture / "events.ndjson").read_bytes()
                                                 .replace(b"81920", b"81921"))
        self.report(capture, 2)

    def test_journal_and_recovery(self):
        fixtures = ROOT / "tests/fixtures"
        self.report(fixtures / "journal/success", 2)
        combined = fixtures / "reader/lifetimes-combined-040-a"
        self.assertEqual(self.report(combined, 4)["result"], "inconclusive")
        export = ROOT / "tests/vm/fixtures/sigkill-armed-readiness"
        recovered = self.tmp / "recovered"
        recovered.mkdir()
        # The guest export keeps its recorded bytes; only this copy moves
        # to the version the reader accepts.
        checkpoint = json.loads((export / "checkpoint.json").read_text())
        checkpoint["schema_version"] = "0.1.7"
        self.assertTrue(commit(checkpoint))
        (recovered / "checkpoint.json").write_text(json.dumps(checkpoint))
        (recovered / "events.ndjson").write_bytes((export / "prefix-events.ndjson").read_bytes())
        self.assertEqual(self.report(recovered, 4, strict=False,
                                     extra=("--allow-partial",))["result"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
