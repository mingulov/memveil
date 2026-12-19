# SPDX-License-Identifier: GPL-3.0-or-later
"""Mint a NEW synthetic fixture from model events using a native encoder.

This never consumes or upgrades a capture. Compile the fixture-only encoder
against the exact product revision first. It derives fresh v4 bytes from
newly authored model values and refuses unknown session/source inputs.
"""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from oracle import experiment


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--encoder',required=True,type=Path)
    p.add_argument('case',choices=['fast','slow','gap','pending','failure','uncertain'])
    p.add_argument('output',type=Path,help='new output directory')
    a=p.parse_args();rows=experiment(a.case)['events']
    for i,row in enumerate(rows): row['seq']=str(i)
    with tempfile.TemporaryDirectory(prefix='synthetic-cleanup-events-') as d:
        events=Path(d)/'events.ndjson'
        events.write_text(''.join(json.dumps(row,separators=(',',':'))+'\n' for row in rows))
        subprocess.run([str(a.encoder),str(a.output),str(events),a.case],check=True)


if __name__=='__main__': main()
