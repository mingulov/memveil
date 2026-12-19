# SPDX-License-Identifier: GPL-3.0-or-later
"""Mint a NEW synthetic repeat control from the model, never a saved capture."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import tempfile
from oracle import experiment, START, MS

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--encoder', required=True, type=Path)
p.add_argument('output', type=Path, help='new output directory')
a = p.parse_args()
rows = experiment('fast')['events']
for ms, state in ((20, 'shared'), (21, 'shared'), (25, 'private')):
    row = deepcopy(rows[-1]); row['ts_ns'] = str(START + ms * MS)
    row['data']['requested_state'] = state
    rows.append(row)
for i, row in enumerate(rows): row['seq'] = str(i)
with tempfile.TemporaryDirectory(prefix='synthetic-repeat-events-') as tmp:
    events = Path(tmp) / 'events.ndjson'
    events.write_text(''.join(json.dumps(r, separators=(',', ':')) + '\n' for r in rows))
    subprocess.run([str(a.encoder), str(a.output), str(events), 'fast'], check=True)
