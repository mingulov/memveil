#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise six explicitly synthetic workload-relative cleanup controls."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parent
EXPECTED={'fast':('within-limit',0),'slow':('beyond-limit',5),
          'gap':('inconclusive',4),'pending':('beyond-limit',5),
          'failure':('inconclusive',4),'uncertain':('inconclusive',4)}


def require(ok, message):
    if not ok: raise ValueError(message)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--memveil',default='memveil',help='installed executable or PATH name')
    args=p.parse_args(); results={}
    for case,(decision,code) in EXPECTED.items():
        cmd=[args.memveil,'profile','cleanup',str(ROOT/case),'--expect','temporary-private',
             '--deadline','10ms','--format','json','--strict']
        result=subprocess.run(cmd,capture_output=True,text=True,check=False)
        require(result.returncode==code,f'{case}: expected exit {code}, got {result.returncode}: {result.stderr}')
        doc=json.loads(result.stdout)
        require(doc['format']=='cleanup-policy-v1' and doc['synthetic'] is True
                and doc['decision']==decision,f'{case}: unexpected model outcome')
        row=doc['summary']; results[case]=doc
        if case in ('fast','slow'):
            delay=2_000_000 if case=='fast' else 50_000_000
            integral=8_192_000_000 if case=='fast' else 204_800_000_000
            require(row['completed_delay_ns']=={'earliest':str(delay),'latest':str(delay)}
                    and row['retained_byte_ns']=={'lower':str(integral),'upper':str(integral)}
                    and row['shared_at_horizon_bytes']=='4096'
                    and row['private_at_horizon_bytes']=='8192',f'{case}: wrong outcome details')
        if case=='gap': require(doc['reason']=='state-detail-incomplete' and row is None,'gap must withhold')
        if case=='pending': require(row['pending_delay_lower_ns']=='70000000'
                                    and row['completed_delay_ns'] is None,'pending must be censored')
        if case=='failure': require(row['completed_delay_ns'] is None
                                    and row['unknown_at_horizon_bytes']=='4096'
                                    and any(x['native_result']=='-5' for x in row['failure_results']),
                                    'failed transition must remain unknown')
        if case=='uncertain': require(row['completed_delay_ns']=={'earliest':'9000000','latest':'11000000'},
                                      'uncertain interval must straddle the deadline')
        print(f'{case}: {decision} (strict exit {code})')
    print('Synthetic model only: not evidence of live guest state, host access or safety.')
    return 0


if __name__=='__main__':
    try: sys.exit(main())
    except (ValueError,KeyError,OSError,json.JSONDecodeError) as error:
        print(f'cleanup example refused: {error}',file=sys.stderr);sys.exit(1)
