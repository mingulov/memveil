# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate synthetic legacy native replay inputs plus an UNCOMMITTED model sidecar.

These files deliberately retain legacy integrity/partial-terminal status.
The sidecar is a test oracle input, not a workload receipt or evidence.
"""
import argparse
import json
from pathlib import Path
from oracle import experiment, characterize


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=['fast','slow','gap','pending','failure','uncertain'])
    p.add_argument('output',type=Path,help='new output directory')
    args=p.parse_args()
    model=experiment(args.case)
    args.output.mkdir(parents=True,exist_ok=False)
    (args.output/'session.json').write_text(json.dumps(model['session'],indent=2)+'\n')
    (args.output/'events.ndjson').write_text(''.join(json.dumps(row,separators=(',',':'))+'\n' for row in model['events']))
    (args.output/'synthetic-model-only.json').write_text(json.dumps({'context':model['context'],'expected':characterize(model)},indent=2)+'\n')

if __name__=='__main__': main()
