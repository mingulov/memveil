# SPDX-License-Identifier: GPL-3.0-or-later
"""Mixed synthetic exposure/copy: requested-scope exit semantics."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tests/cli'))
from memveil_bin import resolve_memveil_bin
BIN=resolve_memveil_bin()
CASES=ROOT/'tests/fixtures/regions/copy-model-050'

class MixedExposureCopy(unittest.TestCase):
    def test_default_reports_partial_but_selected_exposure_remains_available(self):
        with tempfile.TemporaryDirectory() as d:
            ref=Path(d)/'reference'
            common=['--workload','synthetic-copy','--epoch','1','--completed-bytes','1048576','--input-class','generated-file']
            save=subprocess.run([BIN,'profile','save',str(CASES/'mixed-baseline'),'--output',str(ref),*common],capture_output=True,text=True)
            self.assertEqual(save.returncode,0,save.stderr)
            def run(extra):
                return subprocess.run([BIN,'profile','compare',str(ref),str(CASES/'mixed-short'),*common,'--format','json',*extra],capture_output=True,text=True)
            for extra,exit_code in (([],4),(['--metric','pool-used-bytes'],0)):
                with self.subTest(extra=extra):
                    result=run(extra);self.assertEqual(result.returncode,exit_code,result.stderr)
                    doc=json.loads(result.stdout);row,=doc['rows'];self.assertEqual(row['metric'],'pool-used-bytes')
                    self.assertEqual(row['compatibility'],'compatible')
                    copy=doc['copy_activity'];self.assertEqual(copy['readiness_comparison']['reason'],'compatible')
                    self.assertEqual(copy['post_comparison']['reason'],'copy-follow-up-incomplete')
                    self.assertIsNone(copy['post_comparison']['delta_bytes'])
                    self.assertTrue(copy['reference']['synthetic_committed']);self.assertTrue(copy['candidate']['synthetic_committed'])

if __name__=='__main__':unittest.main()
