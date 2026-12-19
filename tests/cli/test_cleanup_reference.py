# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent tiny synthetic per-page oracle, not a native capture verifier."""
import unittest
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1] / "fixtures/regions/cleanup-050"))
from oracle import experiment, characterize, signed_delay

class Reference(unittest.TestCase):
    def test_equal_totals_different_retention(self):
        fast = characterize(experiment('fast'))
        slow = characterize(experiment('slow'))
        for row in (fast, slow):
            self.assertEqual((row['shared_bytes'], row['private_bytes'], row['peak_shared_bytes']), (4096,8192,12288))
            self.assertEqual((row['requests'], row['request_bytes']), (3,16384))
        self.assertEqual((fast['delay_ns'],fast['byte_ms'],fast['decision']), ([2_000_000,2_000_000],8,'pass'))
        self.assertEqual((slow['delay_ns'],slow['byte_ms'],slow['decision']), ([50_000_000,50_000_000],200,'violation'))

    def test_negative_and_censored_controls(self):
        self.assertEqual(characterize(experiment('gap'))['decision'], 'inconclusive')
        pending = characterize(experiment('pending'))
        self.assertEqual((pending['decision'],pending['delay_ns'],pending['completed']),('violation',[70_000_000,None],False))
        failure = characterize(experiment('failure'))
        self.assertEqual((failure['decision'],failure['failure_code'],failure['delay_ns']),('inconclusive',-5,None))
        uncertain = characterize(experiment('uncertain'))
        self.assertEqual((uncertain['decision'],uncertain['delay_ns']),('inconclusive',[9_000_000,11_000_000]))

    def test_uncertain_restoration_endpoint(self):
        self.assertEqual(signed_delay((10_000_000,10_000_000), (19_000_000,21_000_000)),[9_000_000,11_000_000])

    def test_common_cut_not_completion_evidence(self):
        x=experiment('fast'); x['context']['marker_bound']=False
        self.assertEqual(characterize(x)['decision'], 'inconclusive')


class Admission(unittest.TestCase):
    def test_gap_cannot_retain_state_totals(self):
        x=characterize(experiment('gap'))
        self.assertIsNone(x['shared_bytes']); self.assertIsNone(x['private_bytes']); self.assertIsNone(x['peak_shared_bytes'])
        self.assertIsNone(x['delay_ns']); self.assertEqual(x['requests'],2)

    def test_missing_baseline_rejected(self):
        x=experiment('fast'); x['session']['baseline']['complete']=False
        with self.assertRaises(ValueError): characterize(x)

    def test_unresolved_identity_rejected(self):
        x=experiment('fast'); x['events'][0]['data']['resolution']='identity_only'
        with self.assertRaises(ValueError): characterize(x)

    def test_valid_arrival_reordering_is_not_event_reordering(self):
        x=experiment('slow'); expected=characterize(x)
        x['events'][0],x['events'][1]=x['events'][1],x['events'][0]
        for i,event in enumerate(x['events'],1): event['seq']=str(i)
        self.assertEqual(characterize(x),expected)

    def test_invalid_sequence_and_tied_transition_is_withheld(self):
        x=experiment('slow'); x['events'][0],x['events'][1]=x['events'][1],x['events'][0]
        with self.assertRaises(ValueError): characterize(x)
        x=experiment('slow'); x['events'][1]['ts_ns']=x['events'][0]['ts_ns']
        with self.assertRaises(ValueError): characterize(x)

    def test_failure_is_not_restore(self):
        x=characterize(experiment('failure'))
        self.assertEqual((x['unknown_bytes'],x['completed'],x['failure_code']),(4096,False,-5))

if __name__ == '__main__': unittest.main()
