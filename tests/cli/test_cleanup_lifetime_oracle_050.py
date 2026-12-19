# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent page-wise arithmetic on deliberately inert synthetic histories."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'fixtures' / 'regions' / 'cleanup-050'))
from oracle import experiment, START, MS, PAGE
from lifetime_oracle import summarize


class ModelMath(unittest.TestCase):
    def test_completed_and_open_episodes(self):
        expected = {
            'fast': (65536, 393216, [6, 10], 0, []),
            'slow': (262144, 589824, [6, 58], 0, []),
            'pending': (344064, 671744, [6], PAGE, [78]),
        }
        for case, (acquired, total, completed, open_bytes, elapsed) in expected.items():
            with self.subTest(case=case):
                x = summarize(experiment(case))
                self.assertEqual(x['inherited_byte_ns'], 327680*MS)
                self.assertEqual(x['acquired_byte_ns'], acquired*MS)
                self.assertEqual(x['total_byte_ns'], total*MS)
                self.assertEqual(x['completed_ns'], [v*MS for v in completed])
                self.assertEqual(x['open_bytes'], open_bytes)
                self.assertEqual(x['open_elapsed_lower_ns'], [v*MS for v in elapsed])
                self.assertEqual(x['p50_ns'], completed[(len(completed)+1)//2-1]*MS)
                self.assertEqual(x['p95_ns'], completed[-1]*MS)

    def test_repeat_and_duplicate_shared_are_distinct(self):
        m = experiment('fast')
        row = deepcopy(m['events'][-1])
        for ms, state in ((20, 'shared'), (21, 'shared'), (25, 'private')):
            row = deepcopy(row); row['ts_ns'] = str(START+ms*MS)
            row['data']['requested_state'] = state
            m['events'].append(row)
        x = summarize(m)
        self.assertEqual(x['acquired_byte_ns'], 86016*MS)
        self.assertEqual(x['total_byte_ns'], 413696*MS)
        self.assertEqual(x['completed_ns'], [5*MS, 6*MS, 10*MS])
        self.assertEqual((x['p50_ns'], x['p95_ns'], x['max_ns']), (6*MS,10*MS,10*MS))
        self.assertEqual(x['repeated_unique_bytes'], PAGE)

    def test_loss_failure_and_ties_are_not_zero(self):
        for case in ('gap','failure'):
            with self.subTest(case=case), self.assertRaises(ValueError):
                summarize(experiment(case))
        m = experiment('fast'); m['events'][1]['ts_ns'] = m['events'][0]['ts_ns']
        with self.assertRaises(ValueError): summarize(m)


if __name__ == '__main__':
    unittest.main()
