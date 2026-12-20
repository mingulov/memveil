# SPDX-License-Identifier: GPL-3.0-or-later
"""Check native replay against the independent model (no new claims)."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1] / "fixtures/regions/cleanup-050"))
from memveil_bin import resolve_memveil_bin
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from support.seal import seal
from oracle import experiment, characterize

BIN=resolve_memveil_bin()
class NativeReplay(unittest.TestCase):
    def run_case(self, name):
        model=experiment(name)
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)
            raw=seal(model['session'],model['events'])
            (path/'session.json').write_text(json.dumps(model['session']))
            (path/'events.ndjson').write_bytes(raw)
            proc=subprocess.run([BIN,'report','--format','json',str(path)],capture_output=True,text=True)
            self.assertEqual(proc.returncode,0,proc.stderr)
            result=json.loads(proc.stdout)
            strict=subprocess.run([BIN,'report','--strict',str(path)],capture_output=True,text=True)
            self.assertEqual(strict.returncode,4,strict.stderr)
            self.assertEqual(result['integrity']['status'],'verified')
            self.assertNotEqual(result['verdict']['name'],'complete')
            rows={m['name']:m['value'] for m in result['metrics']
                  if not m['dimensions']['device_id'] and not m['dimensions']['pool_id']}
            return characterize(model),rows

    def test_equal_totals_different_delays(self):
        f,fr=self.run_case('fast'); s,sr=self.run_case('slow')
        for name,value in [('known_shared_region_bytes','4096'),('known_private_region_bytes','8192'),('conversion_requests','3'),('conversion_request_bytes','16384')]:
            self.assertEqual(fr[name],value); self.assertEqual(sr[name],value)
        self.assertEqual((f['delay_ns'],s['delay_ns']),([2_000_000]*2,[50_000_000]*2))

    def test_gap_abstains_and_failed_transition_unknown(self):
        gap,gr=self.run_case('gap'); failed,er=self.run_case('failure')
        self.assertIsNone(gr['known_shared_region_bytes']); self.assertIsNone(gap['delay_ns'])
        self.assertEqual(er['unknown_region_bytes'],'4096')
        self.assertEqual((failed['failure_code'],failed['decision']),(-5,'inconclusive'))

if __name__=='__main__': unittest.main()
