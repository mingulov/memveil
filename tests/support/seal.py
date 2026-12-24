# SPDX-License-Identifier: GPL-3.0-or-later
"""Seal authored captures: contiguous sequence plus the SHA-256 event record."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
KINDS = ('bounce_attempt', 'map_result', 'unmap', 'copy', 'sync_request',
         'transition_result', 'pool_sample', 'gap', 'marker', 'counter_snapshot')


RELATIONS = ('mapping_release', 'copy_attribution', 'sync_attribution')


def related(channel):
    """A correlation channel that says the same of each relation."""
    return dict(channel, relations={name: dict(channel) for name in RELATIONS})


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


def sealer():
    """The native helper: MEMVEIL_SEAL_BIN, else the newest cargo build."""
    named = os.environ.get('MEMVEIL_SEAL_BIN')
    if named is not None:
        return named
    target = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target'))
    built = [target / profile / 'memveil-seal' for profile in ('release', 'debug')]
    built = [path for path in built if path.is_file()]
    if not built:
        raise SystemExit('seal: missing memveil-seal (run cargo build --release first)')
    return str(max(built, key=lambda path: path.stat().st_mtime_ns))


def commit(session):
    """Seal the session metadata in place with the product's own code.

    A session that the product refuses keeps a digest of zeros: its
    reader stops at the refusal and never compares the digest. Returns
    whether the session was sealed.
    """
    version = '4' if session.get('schema_version') == '0.3.4' else '3'
    block = {'version': version, 'algorithm': 'sha256', 'sealed_sha256': '0' * 64}
    session['capture']['commitment'] = block
    done = subprocess.run([sealer()], input=json.dumps(session).encode(),
                          capture_output=True)
    if done.returncode not in (0, 2):
        raise RuntimeError('memveil-seal failed: %r' % (done.stderr,))
    if done.returncode == 0:
        block['sealed_sha256'] = done.stdout.decode().strip()
    return done.returncode == 0


def seal(session, events):
    """Number the events, seal the session in place, return the event bytes."""
    raw = b''.join(json.dumps(dict(event, seq=str(index))).encode() + b'\n'
                   for index, event in enumerate(events))
    session['schema_version'] = '0.1.7'
    session['capture']['integrity'] = integrity(raw)
    commit(session)
    return raw


def seal_bytes(path):
    """Seal a capture directory whose events are already numbered from zero."""
    path = Path(path)
    session = json.loads((path / 'session.json').read_text())
    session['capture']['integrity'] = integrity((path / 'events.ndjson').read_bytes())
    commit(session)
    (path / 'session.json').write_text(json.dumps(session))


def seal_directory(path):
    """Renumber and seal one authored capture directory on disk."""
    path = Path(path)
    session = json.loads((path / 'session.json').read_text())
    with open(path / 'events.ndjson') as stream:
        raw = seal(session, (json.loads(line) for line in stream))
    (path / 'session.json').write_text(json.dumps(session))
    (path / 'events.ndjson').write_bytes(raw)
