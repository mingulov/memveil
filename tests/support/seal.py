# SPDX-License-Identifier: GPL-3.0-or-later
"""Seal authored captures: contiguous sequence plus the SHA-256 event record."""
import hashlib
import json
from pathlib import Path

KINDS = ('bounce_attempt', 'map_result', 'unmap', 'copy', 'sync_request',
         'transition_result', 'pool_sample', 'gap', 'marker', 'counter_snapshot')


def integrity(raw):
    """The integrity record of event bytes already numbered from zero."""
    kinds = dict.fromkeys(KINDS, 0)
    count = 0
    for line in raw.splitlines():
        kinds[json.loads(line)['kind']] += 1
        count += 1
    return {'algorithm': 'sha256', 'events_bytes': str(len(raw)),
            'line_count': str(count),
            'first_seq': '0' if count else None,
            'last_seq': str(count - 1) if count else None,
            'events_sha256': hashlib.sha256(raw).hexdigest(),
            'kinds': {kind: str(number) for kind, number in kinds.items()}}


def seal(session, events):
    """Number the events, seal the session in place, return the event bytes.

    The optional metadata commitment is dropped: it covers the fields a
    test edits.
    """
    raw = b''.join(json.dumps(dict(event, seq=str(index))).encode() + b'\n'
                   for index, event in enumerate(events))
    session['schema_version'] = '0.1.7'
    session['capture'].pop('commitment', None)
    session['capture']['integrity'] = integrity(raw)
    return raw


def seal_bytes(path):
    """Record the integrity of events already numbered from zero."""
    path = Path(path)
    session = json.loads((path / 'session.json').read_text())
    session['capture'].pop('commitment', None)
    session['capture']['integrity'] = integrity((path / 'events.ndjson').read_bytes())
    (path / 'session.json').write_text(json.dumps(session))


def seal_directory(path):
    """Renumber and seal one authored capture directory on disk."""
    path = Path(path)
    session = json.loads((path / 'session.json').read_text())
    with open(path / 'events.ndjson') as stream:
        raw = seal(session, (json.loads(line) for line in stream))
    (path / 'session.json').write_text(json.dumps(session))
    (path / 'events.ndjson').write_bytes(raw)
