# SPDX-License-Identifier: GPL-3.0-or-later
"""No character that a terminal obeys goes from a recording to an output as it is."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests'))
from support.program import PROGRAM
from support.seal import seal, sealer

RANGES = ((0x00, 0x1f), (0x7f, 0x9f), (0x200e, 0x200f), (0x2028, 0x202e), (0x2066, 0x2069))
HOSTILE = [chr(code) for first, last in RANGES for code in range(first, last + 1)]
MARK = 'Zq'
PAYLOAD = MARK + ''.join(char + MARK for char in HOSTILE)
# For a field with a limit of 64 bytes.
SHORT = [MARK + MARK.join(HOSTILE[at:at + 10]) + MARK for at in range(0, len(HOSTILE), 10)]
FIXTURES = ('attempts', 'lifecycle/lifecycle-nested', 'reader/exposure-030',
            'reader/context-timeline-synthetic', 'reader/census-pressure-synthetic',
            'ordinary-dma-synthetic')
OUTPUTS = (
    ('report',), ('report', '--format', 'markdown'), ('report', '--format', 'json'),
    ('report', '--assessment'), ('report', '--assessment', '--format', 'json'),
    ('report', '--since', 'FIRST'), ('activity',), ('activity', '--format', 'json'),
    ('top', '--no-wait'), ('top', '--no-wait', '--full'))

# These show only words that the parser checks, no free text of a recording.
SILENT = {output for output in OUTPUTS
          if '--assessment' in output or output[0] == 'activity'}


def leaves(value, path=()):
    """The path of every string, once for each place that differs only in a list index."""
    if isinstance(value, str):
        yield path
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield from leaves(inner, path + (key,))
    elif isinstance(value, list):
        for index, inner in enumerate(value):
            yield from leaves(inner, path + (index,))


def changed(doc, path, text):
    doc = json.loads(json.dumps(doc))
    at = doc
    for step in path[:-1]:
        at = at[step]
    at[path[-1]] = text(at[path[-1]])
    return doc


def allowed(kind, doc, paths):
    """The recordings with hostile text that the parser takes, and that text."""
    out = []
    for path in paths:
        for tries in ([PAYLOAD], SHORT):
            docs = [changed(doc, path, (lambda old: old + tries[0]) if tries[0] == PAYLOAD else lambda _: text)
                    for text in tries]
            lines = b''.join(kind + b' ' + json.dumps(each).encode() + b'\n' for each in docs)
            done = subprocess.run([sealer(), '--check'], input=lines, capture_output=True, check=True)
            answers = done.stdout.decode().splitlines()
            assert len(answers) == len(docs)
            taken = [pair for pair, answer in zip(zip(docs, tries), answers) if answer == 'ok']
            out += taken
            if taken:
                break
    return out


def is_clean(text, where):
    raw = [hex(ord(char)) for char in HOSTILE if char != '\n' and char in text]
    assert not raw, (where, raw, [line for line in text.splitlines() if MARK in line][:2])
    assert '\n' + MARK not in text, where


def run(words, home):
    done = subprocess.run([PROGRAM, *words], capture_output=True, cwd=home)
    return done.returncode, done.stdout.decode(), done.stderr.decode()


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield key
            yield from strings(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from strings(inner)


def check(session, events, payload, first, home, seen):
    raw = seal(session, events)
    (home / 'session.json').write_text(json.dumps(session))
    (home / 'events.ndjson').write_bytes(raw)
    for output in OUTPUTS:
        words = [str(first) if word == 'FIRST' else word for word in output]
        code, out, err = run([*words, str(home)], home)
        is_clean(out, output)
        is_clean(err, output)
        if MARK not in out:
            continue
        seen.add(output)
        if 'json' in output:
            for text in strings(json.loads(out)):
                assert MARK not in text or payload in text, output


@pytest.mark.parametrize('fixture', FIXTURES)
def test_text_of_a_recording(fixture, tmp_path):
    home = ROOT / 'tests/fixtures' / fixture
    session = json.loads((home / 'session.json').read_text())
    events = [json.loads(line) for line in (home / 'events.ndjson').read_text().splitlines()]
    for source in ('kernel.release', 'kernel.build_id', 'config.sha256', 'guest.hypervisor_isolation'):
        session['environment']['evidence'].append(
            {'type': 'provenance', 'source': source, 'interpretation': 'a'})
    first = tmp_path / 'first'
    first.mkdir()
    (first / 'events.ndjson').write_bytes(seal(session, events))
    (first / 'session.json').write_text(json.dumps(session))
    seen = set()
    for doc, payload in allowed(b'session', session, leaves(session)):
        check(doc, [dict(event, session_id=doc['session_id']) for event in events],
              payload, first, tmp_path, seen)
    done = set()
    for index, event in enumerate(events):
        paths = [path for path in leaves(event) if (event['kind'], path) not in done]
        done.update((event['kind'], path) for path in paths)
        for doc, payload in allowed(b'event', event, paths):
            check(json.loads(json.dumps(session)), events[:index] + [doc] + events[index + 1:],
                  payload, first, tmp_path, seen)
    # An output that shows no such text at all would prove nothing.
    assert seen == set(OUTPUTS) - SILENT


def test_the_name_of_a_file(tmp_path):
    name = ''.join(MARK + char for char in HOSTILE if char != '\0')
    for output in OUTPUTS:
        words = [name if word == 'FIRST' else word for word in output]
        code, out, err = run([*words, name], tmp_path)
        assert code and err
        is_clean(out, output)
        is_clean(err, output)
    code, out, err = run([name], tmp_path)
    assert code == 2
    is_clean(err, 'verb')
