#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent check of a capture's committed prefix, shared by the guest lanes."""
import hashlib
import json


def independent(path):
    final = path / 'session.json'
    source = final if final.exists() else path / 'checkpoint.json'
    if not source.exists():
        return None
    doc = json.loads(source.read_bytes())
    declared = doc['capture']['integrity']
    raw = (path / 'events.ndjson').read_bytes()
    extent = int(declared['events_bytes'])
    prefix = raw if final.exists() else raw[:extent]
    assert len(prefix) == extent
    assert hashlib.sha256(prefix).hexdigest() == declared['events_sha256']
    lines = prefix.splitlines(keepends=True)
    assert all(line.endswith(b'\n') for line in lines)
    assert len(lines) == int(declared['line_count'])
    counts = dict.fromkeys(declared['kinds'], 0)
    for seq, line in enumerate(lines):
        event = json.loads(line)
        assert event['session_id'] == doc['session_id']
        assert event['seq'] == str(seq)
        counts[event['kind']] += 1
    assert {key: str(value) for key, value in counts.items()} == declared['kinds']
    if not final.exists():
        assert doc['capture']['finalized'] is False
        assert doc['capture']['end_reason'] == 'checkpoint'
        assert int(doc['capture']['checkpoint_generation']) > 0
    return doc
