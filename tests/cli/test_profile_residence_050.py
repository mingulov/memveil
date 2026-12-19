# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare native state residence against the independent per-page model.

These are synthetic controls, not evidence about live private/shared memory.
"""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / 'tests' / 'fixtures' / 'regions' / 'cleanup-050'
sys.path.insert(0, str(ROOT / 'tests' / 'cli'))
sys.path.insert(0, str(FIX))
from memveil_bin import resolve_memveil_bin
from oracle import experiment, START, MS
from lifetime_oracle import summarize
BIN = resolve_memveil_bin()


def native(path):
    p = subprocess.run([BIN, 'profile', 'residence', str(path), '--format', 'json'],
                       capture_output=True, text=True, check=False)
    if p.returncode != 0:
        raise AssertionError((p.returncode, p.stderr))
    return json.loads(p.stdout)


class ResidenceArithmetic(unittest.TestCase):
    def test_exact_page_histories_match_native(self):
        for name in ('fast', 'slow', 'pending', 'repeat'):
            with self.subTest(case=name):
                model = experiment('fast' if name == 'repeat' else name)
                if name == 'repeat':
                    for ms, state in ((20, 'shared'), (21, 'shared'), (25, 'private')):
                        row = deepcopy(model['events'][-1]); row['ts_ns'] = str(START+ms*MS)
                        row['data']['requested_state'] = state; model['events'].append(row)
                expected = summarize(model)
                path = FIX/'repeated-capture' if name == 'repeat' else ROOT/'examples'/'cleanup-050'/name
                doc = native(path)
                self.assertEqual(doc['scope'], 'admitted-synthetic-state')
                self.assertIsNone(doc['policy_decision'])
                self.assertTrue(doc['synthetic'])
                row = doc['episode_history']
                for output, ref in (('inherited_byte_ns', 'inherited_byte_ns'),
                                    ('acquired_byte_ns', 'acquired_byte_ns'),
                                    ('union_shared_byte_ns', 'total_byte_ns'),
                                    ('repeated_acquired_bytes', 'repeated_unique_bytes'),
                                    ('open_acquired_bytes', 'open_bytes'),
                                    ('completed_p50_ns', 'p50_ns'),
                                    ('completed_p95_ns', 'p95_ns'),
                                    ('completed_max_ns', 'max_ns')):
                    value = expected[ref]
                    self.assertEqual(row[output], None if value is None else str(value), output)
                self.assertEqual(row['completed_byte_episodes'], str(len(expected['completed_ns'])*4096))
                self.assertEqual(row['open_inherited_bytes'], '4096')
                open_elapsed = expected['open_elapsed_lower_ns']
                self.assertEqual(row['open_max_elapsed_lower_ns'], str(max(open_elapsed)) if open_elapsed else None)
                self.assertFalse(row['quantile_budget_exceeded'])

    def test_loss_and_failed_region_are_not_unqualified_zero(self):
        gap = native(ROOT/'examples'/'cleanup-050'/'gap')
        self.assertIsNone(gap['episode_history'])
        self.assertEqual(gap['reason'], 'state-detail-incomplete')
        failure = native(ROOT/'examples'/'cleanup-050'/'failure')
        self.assertEqual(failure['episode_history']['qualified_bytes'], '8192')
        self.assertEqual(failure['episode_history']['excluded_bytes'], '4096')
        self.assertEqual(failure['handoff']['uncertain_restoration_bytes'], '4096')

    def test_uncertain_handoff_stays_a_range(self):
        doc = native(ROOT/'examples'/'cleanup-050'/'uncertain')
        self.assertEqual(doc['handoff']['completed_first_delay_ns'],
                         {'earliest': '9000000', 'latest': '11000000'})


if __name__ == '__main__':
    unittest.main()
