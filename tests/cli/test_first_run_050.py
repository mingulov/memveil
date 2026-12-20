# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent installed-CLI acceptance of the single-capture assessment.

The queue example is synthetic; it checks claims and abstentions, not CVM
behavior or access to a host. No provider service or saved reference is used.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests' / 'cli'))
from memveil_bin import resolve_memveil_bin

BIN = resolve_memveil_bin()
EX = ROOT / 'examples'
CAPTURE = EX / 'ordinary-dma-synthetic'
POLICY = EX / 'policies' / 'dma-queue-demo.json'


def assess(capture=CAPTURE, *args):
    return subprocess.run([BIN, 'report', '--assessment', *args, str(capture)],
                          capture_output=True, text=True, check=False)


class FirstRunAcceptance(unittest.TestCase):
    def test_without_policy_is_descriptive_and_no_reference_is_required(self):
        proc = assess(CAPTURE, '--format', 'json')
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc['kind'], 'first-run-assessment')
        self.assertIsNone(doc['policy'])
        self.assertFalse(doc['capture']['attestation_used'])
        self.assertTrue(doc['questions'])
        self.assertIn('unknown', {q['outcome'] for q in doc['questions']})
        sources = {r['id']: r for r in doc['source_declarations']}
        self.assertEqual(sources['dma-virtio-paths']['declared_status'], 'available')
        for name in ('conversion-requests', 'heap-dmabuf-objects', 'ghcb-exceptions',
                     'tdx-conversions', 'tdx-ve-metadata', 'vmbus-channels'):
            self.assertEqual(sources[name]['declared_status'], 'not-recorded', name)
        for q in doc['questions']:
            self.assertIn(q['outcome'], {'observed', 'measured-zero',
                                         'retained-lower-bound', 'unknown'})
            for field in ('question', 'reason', 'scope', 'evidence',
                          'profile', 'next_check', 'time_ns', 'observations'):
                self.assertIn(field, q)

    def test_every_view_states_that_a_hostile_kernel_can_fake_it(self):
        text = assess(CAPTURE)
        self.assertEqual(text.returncode, 0, text.stderr)
        doc = json.loads(assess(CAPTURE, '--format', 'json').stdout)
        self.assertIn('hostile kernel', doc['trust_model'])
        self.assertIn(doc['trust_model'], text.stdout.splitlines())

    def test_authored_rule_reveals_contradiction_and_unrelated_unknown(self):
        proc = assess(CAPTURE, '--format', 'json', '--strict', '--policy', str(POLICY))
        self.assertEqual(proc.returncode, 5, proc.stderr)
        doc = json.loads(proc.stdout)
        rules = {r['rule_id']: r for r in doc['policy']['rules']}
        self.assertEqual(rules['no-queue-use']['result'], 'violates')
        self.assertIn('dmq-1-1-use', rules['no-queue-use']['evidence_ids'])
        self.assertEqual(rules['no-queue-use']['scope_id'], 'offline-report-scope')
        self.assertEqual(rules['no-queue-use']['clock_domain'], 'guest_monotonic_active')
        self.assertEqual(rules['no-queue-use']['evidence_time_ns'], ['1126000000', '1226000000'])
        self.assertEqual(rules['device-peer-permitted']['result'], 'inconclusive')
        for rule in rules.values():
            for field in ('scope_id', 'evidence_ids', 'clock_domain',
                          'missing_sources', 'detail_gaps', 'reason', 'next_check', 'evidence_time_ns'):
                self.assertIn(field, rule)

    def test_human_output_explains_both_rule_outcomes_and_evidence(self):
        proc = assess(CAPTURE, '--strict', '--policy', str(POLICY))
        self.assertEqual(proc.returncode, 5, proc.stderr)
        for part in ('no-queue-use', 'violates', 'device-peer-permitted',
                     'inconclusive', 'dmq-1-1-use'):
            self.assertIn(part, proc.stdout)

    def test_copy_lower_bound_survives_unrelated_loss_without_fabricating_zero(self):
        rows = {}
        for name in ('baseline', 'partial', 'mismatch', 'zero'):
            capture = EX / 'copy-profile-050' / name
            proc = assess(capture, '--format', 'json')
            self.assertEqual(proc.returncode, 0, (name, proc.stderr))
            rows[name] = {q['question']: q for q in json.loads(proc.stdout)['questions']}
        key = 'cpu-copy-original-to-bounce'
        for name in ('baseline', 'partial'):
            self.assertEqual(rows[name][key]['outcome'], 'retained-lower-bound')
            self.assertEqual(rows[name][key]['observations']['retained-copy-bytes'], '4096')
        # An incompatible source is descriptive, not an admissible lower bound.
        self.assertNotEqual(rows['mismatch'][key]['outcome'], 'retained-lower-bound')
        # A trace with no independently witnessed path is not a measured zero.
        self.assertEqual(rows['zero'][key]['outcome'], 'unknown')
        self.assertNotIn('retained-copy-bytes', rows['zero'][key]['observations'])

    def test_strict_coverage_exit_is_preserved_without_policy(self):
        capture = EX / 'copy-profile-050' / 'partial'
        plain = subprocess.run([BIN, 'report', '--strict', '--format', 'json', str(capture)],
                               capture_output=True, text=True, check=False)
        summary = assess(capture, '--strict', '--format', 'json')
        self.assertEqual(plain.returncode, 4, plain.stderr)
        self.assertEqual(summary.returncode, plain.returncode, summary.stderr)
        self.assertIsNone(json.loads(summary.stdout)['policy'])

    def test_identical_guest_histories_are_indistinguishable(self):
        # Pure model control: a hypothetical host action with no guest-visible
        # effect changes no input. This is not a real host experiment.
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / 'first'
            second = Path(tmp) / 'second'
            shutil.copytree(CAPTURE, first)
            shutil.copytree(CAPTURE, second)
            a = assess(first, '--format', 'json')
            b = assess(second, '--format', 'json')
            self.assertEqual((a.returncode, b.returncode), (0, 0), (a.stderr, b.stderr))
            self.assertEqual(json.loads(a.stdout), json.loads(b.stdout))
            for row in json.loads(a.stdout)['questions']:
                self.assertNotEqual(row['outcome'], 'leak')

    def test_corruption_cannot_produce_a_passing_assessment(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp) / 'capture'
            shutil.copytree(CAPTURE, capture)
            with (capture / 'events.ndjson').open('ab') as out:
                out.write(b'tamper\n')
            proc = assess(capture, '--format', 'json', '--strict', '--policy', str(POLICY))
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(proc.stdout, '')
            self.assertIn('unverified', proc.stderr)


if __name__ == '__main__':
    unittest.main()
