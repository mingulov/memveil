#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Literal-byte mutation oracle, version refusals, and renderer contracts."""
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests'))
from preload_env import preload_env
sys.path.insert(0, str(ROOT / 'tests' / 'cli'))
from memveil_bin import resolve_memveil_bin
from support.seal import commit

FIXTURES = ROOT / 'tests/fixtures/reader'
BIN = Path(resolve_memveil_bin())
VALIDATOR = runpy.run_path(str(ROOT / 'tools/validate-schemas'))


def report(path, *args):
    return subprocess.run([str(BIN), 'report', *args, str(path)],
                          text=True, capture_output=True)


class RefusalTests(unittest.TestCase):
    def test_every_command_says_why_a_changed_recording_is_refused(self):
        said = ('session.json: the metadata commitment is missing: '
                'the file was changed, or MemVeil did not write it')
        whole = FIXTURES / 'sealed-complete'
        doc = json.loads((whole / 'session.json').read_text())
        del doc['capture']['commitment']
        work = ('--workload', 'w', '--epoch', '1')
        with tempfile.TemporaryDirectory(prefix='memveil-unsealed-') as tmp:
            bare, reference = Path(tmp) / 'bare', Path(tmp) / 'reference'
            bare.mkdir()
            shutil.copy(whole / 'events.ndjson', bare)
            (bare / 'session.json').write_text(json.dumps(doc))
            save = [BIN, 'profile', 'save', whole, '--output', reference, *work]
            subprocess.run(save, check=True, capture_output=True)
            for args in (
                    ('report', bare), ('top', bare), ('activity', bare),
                    ('compare', whole, bare, '--left-role', 'a', '--right-role', 'b',
                     '--left-workload', 'w', '--right-workload', 'w',
                     '--left-epoch', '1', '--right-epoch', '2', '--metric', 'x'),
                    ('profile', 'save', bare, '--output', Path(tmp) / 'new', *work),
                    ('profile', 'compare', reference, bare, *work)):
                with self.subTest(args=args[:2]):
                    proc = subprocess.run([BIN, *args], text=True, capture_output=True)
                    self.assertEqual((proc.returncode, proc.stdout), (2, ''))
                    self.assertIn(said, proc.stderr)


class IntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (ROOT / 'build/shim').mkdir(parents=True, exist_ok=True)
        subprocess.run(['clang', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-shared', '-fPIC', str(ROOT / 'tests/cli/capture_faults.c'),
                        '-o', str(ROOT / 'build/shim/capture_faults.so')], check=True)

    def test_finalized_special_files_refuse_before_reading(self):
        for fixture in ('sealed-complete', 'sealed-empty', 'complete-stop'):
            for name in ('session.json', 'events.ndjson'):
                for kind in ('fifo', 'directory', 'device-link'):
                    with self.subTest(fixture=fixture, name=name, kind=kind), tempfile.TemporaryDirectory() as tmp:
                        path = Path(tmp)
                        for entry in ('session.json', 'events.ndjson'):
                            shutil.copy(FIXTURES / fixture / entry, path)
                        target = path / name
                        target.unlink()
                        if kind == 'fifo':
                            os.mkfifo(target)
                        elif kind == 'directory':
                            target.mkdir()
                        else:
                            target.symlink_to('/dev/null')
                        for verb in ('report', 'top'):
                            for flags in ((), ('--allow-partial',), ('--strict',), ('--allow-partial', '--strict')):
                                proc = subprocess.run([str(BIN), verb, *flags, str(path)],
                                                      capture_output=True, timeout=3)
                                self.assertEqual(proc.returncode, 2, proc.stderr)
                                self.assertEqual(proc.stdout, b'')
                                self.assertTrue(proc.stderr)

    @unittest.skip('Rust reader never calls fdopen (no C stdio), '
                     'so the injected failure cannot fire; exit 0 with normal '
                     'output is correct. Open-failure refusals stay covered by '
                     'test_finalized_special_files_refuse_before_reading plus the '
                     'native fault-injection harness (src/capture/writer.rs '
                     'faults::FaultPlan pwrite/fsync/truncate/rename faults) and '
                     'reader refusal tests in src/capture/reader.rs.')
    def test_stream_creation_failure_is_reported_after_regular_open(self):
        for verb in ('report', 'top'):
            with self.subTest(verb=verb), tempfile.TemporaryDirectory() as tmp:
                marker = Path(tmp) / 'reached'
                env = dict(preload_env(BIN, ROOT / 'build/shim/capture_faults.so'),
                           MEMVEIL_TEST_NO_BPF='1', MV_FAIL_FDOPEN_EVENTS='1', MV_FAULT_MARKER=str(marker))
                proc = subprocess.run([str(BIN), verb, str(FIXTURES / 'sealed-complete')],
                                      env=env, capture_output=True, timeout=3)
                self.assertEqual(marker.read_text(), 'events-fdopen-failure')
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertEqual(proc.stdout, b'')
                self.assertIn(b'cannot open stream', proc.stderr)

    def test_open_time_fifo_swap_reads_the_pinned_regular_descriptor(self):
        for verb in ('report', 'top'):
            for flags in ((), ('--allow-partial',), ('--strict',), ('--allow-partial', '--strict')):
                with self.subTest(verb=verb, flags=flags), tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp)
                    for name in ('session.json', 'events.ndjson'):
                        shutil.copy(FIXTURES / 'sealed-complete' / name, path)
                    marker = path / 'reached'
                    env = dict(preload_env(BIN, ROOT / 'build/shim/capture_faults.so'),
                               MEMVEIL_TEST_NO_BPF='1', MV_FINAL_OPEN_SWAP=str(path / 'events.ndjson'),
                               MV_FAULT_MARKER=str(marker))
                    proc = subprocess.run([str(BIN), verb, *flags, str(path)], env=env,
                                          capture_output=True, timeout=3)
                    self.assertEqual(marker.read_text(), 'events-open-swap')
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertTrue(proc.stdout)
                    self.assertTrue((path / 'events.ndjson').is_fifo())
                    self.assertEqual((path / 'events.ndjson.saved').read_bytes(),
                                     (FIXTURES / 'sealed-complete/events.ndjson').read_bytes())

    def test_finalized_regular_symlinks_and_hardlinks_remain_compatible(self):
        for kind in ('symlink', 'hardlink'):
            for fixture in ('sealed-complete', 'complete-stop'):
                with self.subTest(kind=kind, fixture=fixture), tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp)
                    for name in ('session.json', 'events.ndjson'):
                        if kind == 'symlink':
                            (path / name).symlink_to(FIXTURES / fixture / name)
                        else:
                            shutil.copy(FIXTURES / fixture / name, path / (name + '.real'))
                            os.link(path / (name + '.real'), path / name)
                    for verb in ('report', 'top'):
                        proc = subprocess.run([str(BIN), verb, str(path)], capture_output=True, timeout=3)
                        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_pristine_and_partial_all_renderers(self):
        for name, strict_exit in [('sealed-complete', 0), ('sealed-partial', 4),
                                  ('sealed-empty', 4)]:
            path = FIXTURES / name
            session, summary = VALIDATOR['validate_capture'](path)
            raw = (path / 'events.ndjson').read_bytes()
            capture = json.loads((path / 'session.json').read_text())['capture']
            sealed = capture['integrity']
            self.assertEqual(sealed['events_sha256'], hashlib.sha256(raw).hexdigest())
            for fmt in ('json', 'text', 'markdown'):
                for flags, wanted in [((), 0), (('--strict',), strict_exit)]:
                    with self.subTest(name=name, fmt=fmt, flags=flags):
                        proc = report(path, '--format', fmt, *flags)
                        self.assertEqual(proc.returncode, wanted, proc.stderr)
                        if fmt == 'json':
                            doc = json.loads(proc.stdout)
                            self.assertEqual(doc['schema_version'], '0.1.4')
                            self.assertEqual(doc['integrity'], {
                                'status': 'verified', 'verified_bytes': str(len(raw)),
                                'verified_events': sealed['line_count'],
                                'commitment': 'verified'})
                            VALIDATOR['compare_report_obj'](doc, session, summary)
                        else:
                            self.assertIn('integrity: verified', proc.stdout)
                            self.assertIn('no authenticity claim', proc.stdout)

    def test_ordinary_fixtures_all_renderers(self):
        for name in ('counters-single', 'f2-dangling-split-copy-ok', 'complete-stop', 'ev012'):
            path = FIXTURES / name
            session, summary = VALIDATOR['validate_capture'](path)
            for fmt in ('json', 'text', 'markdown'):
                with self.subTest(name=name, fmt=fmt):
                    proc = report(path, '--format', fmt)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    if fmt == 'json':
                        doc = json.loads(proc.stdout)
                        strict = report(path, '--strict').returncode
                        self.assertEqual(strict, 0 if doc['verdict']['name'] == 'complete' else 4)
                        VALIDATOR['compare_report_obj'](doc, session, summary)
                    else:
                        self.assertIn('integrity: verified', proc.stdout)

    def test_unsealed_session_refuses_in_every_mode(self):
        original = json.loads((FIXTURES / 'sealed-complete/session.json').read_text())
        changed = 'the metadata commitment is missing: the file was changed, or MemVeil did not write it'
        with tempfile.TemporaryDirectory(prefix='memveil-unsealed-') as tmp:
            path = Path(tmp)
            shutil.copy(FIXTURES / 'sealed-complete/events.ndjson', path)
            for gone, why in ((('integrity', 'commitment'), 'integrity'),
                              (('integrity',), 'integrity'), (('commitment',), changed)):
                doc = copy.deepcopy(original)
                for key in gone:
                    del doc['capture'][key]
                (path / 'session.json').write_text(json.dumps(doc))
                with self.assertRaises(VALIDATOR['Error']):
                    VALIDATOR['validate_capture'](path)
                for flags in ((), ('--strict',), ('--allow-partial',)):
                    with self.subTest(gone=gone, flags=flags):
                        proc = report(path, *flags)
                        self.assertEqual(proc.returncode, 2, proc.stderr)
                        self.assertEqual(proc.stdout, '')
                        self.assertIn(why, proc.stderr)

    def test_session_without_a_required_key_refuses_in_every_version(self):
        # One recording per accepted version, and the two kinds of checkpoint.
        captures = {
            '0.1.7': (FIXTURES / 'sealed-complete', FIXTURES / 'open-checkpoint'),
            '0.2.0': tuple(ROOT / 'tests/fixtures/journal' / name
                           for name in ('success', 'open-checkpoint')),
            '0.3.2': (ROOT / 'examples/observations-compare/reference',),
            '0.3.3': (FIXTURES / 'lifetimes-combined-040-a',),
            '0.3.4': (ROOT / 'examples/copy-profile-050/baseline',),
        }
        keys = (('quality', 'correlation', 'relations'), ('stop', 'checkpoint_failures'))
        for version, sources in captures.items():
            for source in sources:
                name = 'session.json' if (source / 'session.json').exists() else 'checkpoint.json'
                original = json.loads((source / name).read_text())
                self.assertEqual(original['schema_version'], version)
                for key in keys:
                    doc = copy.deepcopy(original)
                    inner = doc
                    for part in key[:-1]:
                        inner = inner[part]
                    del inner[key[-1]]
                    why = (f"{name}: {'.'.join(key)} is missing: "
                           'the file was changed, or MemVeil did not write it')
                    with tempfile.TemporaryDirectory(prefix='memveil-missing-') as tmp:
                        path = Path(tmp)
                        shutil.copy(source / 'events.ndjson', path)
                        (path / name).write_text(json.dumps(doc))
                        for verb, *flags in (('report', '--allow-partial'), ('top', '--allow-partial'),
                                             ('report', '--strict', '--allow-partial')):
                            with self.subTest(source=source.name, key=key, verb=verb, flags=flags):
                                proc = subprocess.run([str(BIN), verb, *flags, str(path)],
                                                      text=True, capture_output=True)
                                self.assertEqual(proc.returncode, 2, proc.stderr)
                                self.assertEqual(proc.stdout, '')
                                self.assertIn(why, proc.stderr)

    def test_mutations_refuse_in_every_mode(self):
        source = FIXTURES / 'sealed-complete'
        original = (source / 'session.json').read_bytes()
        raw = (source / 'events.ndjson').read_bytes()
        lines = raw.splitlines(keepends=True)
        self.assertGreaterEqual(len(lines), 3)
        edits = {
            'delete-first': b''.join(lines[1:]),
            'delete-middle': b''.join(lines[:1] + lines[2:]),
            'delete-last': b''.join(lines[:-1]),
            'same-length': raw.replace(b'4096', b'4097', 1),
            'append': raw + lines[-1],
            'swap': b''.join([lines[1], lines[0]] + lines[2:]),
            'duplicate': b''.join(lines[:1] + lines),
            'missing-newline': raw[:-1],
            'truncated-tail': raw[:-10],
            'whitespace': raw.replace(b'{', b'{ ', 1),
            'carriage-return': raw.replace(b'\n', b'\r\n', 1),
        }
        self.assertEqual(len(edits['same-length']), len(raw))
        for name, changed in edits.items():
            self.assertNotEqual(changed, raw, name)
        session_edits = {}
        base = json.loads(original)
        for field in ('events_bytes', 'line_count', 'kinds', 'events_sha256'):
            changed = copy.deepcopy(base)
            integrity = changed['capture']['integrity']
            if field == 'events_bytes':
                integrity[field] = str(len(raw) + 1)
            elif field == 'line_count':
                integrity[field] = str(len(lines) + 1)
                integrity['last_seq'] = str(len(lines))
                integrity['kinds']['marker'] = '1'
            elif field == 'kinds':
                integrity['kinds']['bounce_attempt'] = str(int(integrity['kinds']['bounce_attempt']) - 1)
                integrity['kinds']['marker'] = '1'
            else:
                integrity[field] = '0' * 64
            session_edits[field] = json.dumps(changed).encode()
        with tempfile.TemporaryDirectory(prefix='memveil-integrity-') as tmp:
            path = Path(tmp)
            cases = [(name, original, data) for name, data in edits.items()]
            cases += [(name, data, raw) for name, data in session_edits.items()]
            for name, session_bytes, events_bytes in cases:
                (path / 'session.json').write_bytes(session_bytes)
                (path / 'events.ndjson').write_bytes(events_bytes)
                if name in edits:
                    self.assertEqual((path / 'session.json').read_bytes(), original)
                with self.assertRaises(VALIDATOR['Error'], msg=name):
                    VALIDATOR['validate_capture'](path)
                for fmt in ('json', 'text', 'markdown'):
                    for flags in ((), ('--strict',), ('--allow-partial',),
                                  ('--strict', '--allow-partial')):
                        with self.subTest(mutation=name, fmt=fmt, flags=flags):
                            proc = report(path, '--format', fmt, *flags)
                            self.assertEqual(proc.returncode, 2, proc.stderr)
                            self.assertEqual(proc.stdout, '')
                            self.assertTrue(proc.stderr)
                            if name in session_edits:
                                self.assertIn('integrity', proc.stderr)
                                self.assertIn('mismatch', proc.stderr)

    def test_literal_chunk_boundaries_and_line_limit(self):
        source = FIXTURES / 'sealed-complete'
        original = json.loads((source / 'session.json').read_text())
        lines = (source / 'events.ndjson').read_bytes().splitlines(keepends=True)
        with tempfile.TemporaryDirectory(prefix='memveil-chunks-') as tmp:
            path = Path(tmp)
            for length, expected in [(65535, 0), (65536, 0), (65537, 2)]:
                raw = b' ' * (length - len(lines[0])) + b''.join(lines)
                session = copy.deepcopy(original)
                session['capture']['integrity']['events_bytes'] = str(len(raw))
                session['capture']['integrity']['events_sha256'] = hashlib.sha256(raw).hexdigest()
                self.assertTrue(commit(session))
                (path / 'session.json').write_text(json.dumps(session))
                (path / 'events.ndjson').write_bytes(raw)
                proc = report(path, '--format', 'json')
                self.assertEqual(proc.returncode, expected, proc.stderr)
                if expected == 0:
                    doc = json.loads(proc.stdout)
                    self.assertEqual(doc['integrity']['verified_bytes'], str(len(raw)))
                    self.assertEqual(doc['integrity']['verified_events'], '3')
                else:
                    self.assertIn('line too large', proc.stderr)
                    self.assertEqual(proc.stdout, '')

    def test_unknown_version_all_modes(self):
        with tempfile.TemporaryDirectory(prefix='memveil-version-') as tmp:
            path = Path(tmp)
            shutil.copy(FIXTURES / 'sealed-complete/events.ndjson', path)
            doc = json.loads((FIXTURES / 'sealed-complete/session.json').read_text())
            earlier = 'recorded by an earlier MemVeil, record it again'
            for version in ('0.99.0', '0.1.1', '0.1.2', '0.1.3', '0.1.4', '0.1.5', '0.1.6', '0.3.0', '0.3.1'):
                why = 'unsupported version' if version == '0.99.0' else earlier
                if version == '0.1.6':
                    why += ' or read it with MemVeil 0.6.0'
                doc['schema_version'] = version
                (path / 'session.json').write_text(json.dumps(doc))
                for flags in ((), ('--strict',), ('--allow-partial',)):
                    with self.subTest(version=version, flags=flags):
                        proc = report(path, *flags)
                        self.assertEqual(proc.returncode, 2)
                        self.assertEqual(proc.stdout, '')
                        self.assertIn(why, proc.stderr)

    def test_report_integrity_oracle_rejects_false_claims(self):
        path = FIXTURES / 'complete-stop'
        session, summary = VALIDATOR['validate_capture'](path)
        doc = json.loads(report(path, '--format', 'json').stdout)
        mutations = []
        for field, value in [('status', 'legacy_unverified'), ('verified_bytes', '1'),
                             ('verified_events', '1'), ('commitment', 'absent')]:
            altered = copy.deepcopy(doc)
            altered['integrity'][field] = value
            mutations.append(altered)
        altered = copy.deepcopy(doc)
        del altered['integrity']
        mutations.append(altered)
        for index, altered in enumerate(mutations):
            with self.subTest(mutation=index):
                with self.assertRaises(VALIDATOR['Error']):
                    VALIDATOR['compare_report_obj'](altered, session, summary)


if __name__ == '__main__':
    unittest.main()
