#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise synthetic guest-wide copy profiling without live hardware."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parent
EXPECTED={'baseline':('compatible','0',0),'changed':('compatible','4096',0),
          'zero':('compatible','-4096',0),'mismatch':('copy-source-mismatch',None,4),
          'partial':('copy-coverage-incomplete',None,4),'short':('compatible','0',4)}


def require(ok,message):
    if not ok: raise ValueError(message)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--memveil',default='memveil',help='installed executable or PATH name')
    args=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='synthetic-copy-reference-') as tmp:
        ref=Path(tmp)/'reference'
        save=subprocess.run([args.memveil,'profile','save',str(ROOT/'baseline'),'--output',str(ref),
             '--workload','synthetic-copy','--epoch','1','--completed-bytes','1048576',
             '--input-class','generated-file'],capture_output=True,text=True,check=False)
        require(save.returncode==0,f'profile save exit {save.returncode}: {save.stderr}')
        def compare(case,input_class='generated-file',completed='1048576'):
            cmd=[args.memveil,'profile','compare',str(ref),str(ROOT/case),'--workload','synthetic-copy',
                 '--epoch','1','--completed-bytes',completed,'--input-class',input_class,
                 '--vary','block-size','--format','json']
            return subprocess.run(cmd,capture_output=True,text=True,check=False)
        for case,(reason,delta,expected_exit) in EXPECTED.items():
            result=compare(case)
            require(result.returncode==expected_exit,f'{case}: expected exit {expected_exit}, got {result.returncode}: {result.stderr}')
            output=json.loads(result.stdout); block=output['copy_activity']; row=block['readiness_comparison']
            require(block['scope']=='guest-wide' and row['reason']==reason,f'{case}: source/coverage reason differs')
            if delta is None:
                require(row['delta_bytes'] is None and row['normalized'] is None,f'{case}: expected withheld values')
            else:
                require(row['delta_bytes']['original_to_bounce_bytes']==delta,f'{case}: wrong directional delta')
                normalized=row['normalized']
                require(normalized['provenance']=='caller-asserted-denominator'
                        and normalized['reference']=={'numerator':'4294967296','denominator':'1048576'},
                        f'{case}: wrong reference normalization')
                candidate={'baseline':'4294967296','changed':'8589934592','zero':'0','short':'4294967296'}[case]
                require(normalized['candidate']=={'numerator':candidate,'denominator':'1048576'},f'{case}: wrong candidate normalization')
            if case=='short':
                post=block['post_comparison']
                require(post['reason']=='copy-follow-up-incomplete' and post['delta_bytes'] is None,
                        'incomplete follow-up must be withheld despite compatible readiness')
            print(f'{case}: {reason} (exit {expected_exit})')
        mismatch=compare('changed',input_class='other-generated')
        require(mismatch.returncode==4,'input-class mismatch must be inconclusive')
        row=json.loads(mismatch.stdout)['copy_activity']['readiness_comparison']
        require(row['reason']=='input-class-mismatch' and row['normalized'] is None,'input-class mismatch was not withheld')
        require(compare('changed',completed='0').returncode==2,'zero completed-byte denominator must be refused')
        no_work=Path(tmp)/'reference-without-denominator'
        save=subprocess.run([args.memveil,'profile','save',str(ROOT/'baseline'),'--output',str(no_work),
             '--workload','synthetic-copy','--epoch','1','--input-class','generated-file'],
             capture_output=True,text=True,check=False)
        require(save.returncode==0,'reference without denominator should remain descriptive')
        missing=subprocess.run([args.memveil,'profile','compare',str(no_work),str(ROOT/'changed'),
             '--workload','synthetic-copy','--epoch','1','--completed-bytes','1048576',
             '--input-class','generated-file','--format','json'],capture_output=True,text=True,check=False)
        require(missing.returncode==0,'raw compatible comparison should remain descriptive')
        row=json.loads(missing.stdout)['copy_activity']['readiness_comparison']
        require(row['normalized'] is None and row['normalization_reason']=='completed-bytes-not-declared',
                'missing denominator must withhold normalization')
    print('Synthetic model only; the denominator and varied factor are caller assertions.')
    return 0


if __name__=='__main__':
    try: sys.exit(main())
    except (ValueError,KeyError,OSError,json.JSONDecodeError) as error:
        print(f'copy profile example refused: {error}',file=sys.stderr);sys.exit(1)
