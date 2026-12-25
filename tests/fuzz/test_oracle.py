#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Negative controls for accepted-report validation; every input uses real replay."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'tests/fuzz'), str(ROOT / 'tests')]
import run
from report_oracle import as_written, commitment_matches, workload_order
from support import recording
from support.program import PROGRAM as BIN
from support.seal import commit


def authored_workload_boundary():
    """A new synthetic empty-event control, not a relabelled measurement."""
    template = ROOT / 'tests/fixtures/reader/sealed-empty' / 'session.json'
    session = json.loads(template.read_text())
    assert session['synthetic']
    session['session_id'] = 'synthetic-workload-oracle'
    start = 2**53 + 1
    capture = session['capture']
    capture['window'] = {'start_ns': str(start), 'end_ns': str(start + 80_000_001)}
    capture['filters'] = {'matched': False}
    session['workload_boundary'] = {
        'readiness_ns': str(start), 'active_end_ns': str(start + 80_000_000),
        'requested_follow_up_ns': '10000000', 'rejected': False,
        'receipt': {'completion_earliest_ns': str(start + 9_000_000),
                    'completion_latest_ns': str(start + 10_000_000),
                    'received_ns': str(start + 10_001_000),
                    'exit_status': '0', 'signal': None},
    }
    capture['commitment'] = hashlib.sha256(as_written(session)).hexdigest()
    return session


SHARING = {
    'complete': False, 'reason': 'records-lost',
    'ranges': [
        {'range_id': 'r-1', 'pages': '512', 'returned_pages': '512', 'failed_pages': '0',
         'opened': {'entry_ns': None, 'exit_ns': '9007199254740993'},
         'last_return': {'entry_ns': '9007199254740994', 'exit_ns': '9007199254740995'},
         'sharer': {'function': 'planted_share', 'module': 'planted_mod',
                    'module_loaded_at_end': True, 'reason': 'named'}},
        {'range_id': 'r-2', 'pages': '3', 'returned_pages': '0', 'failed_pages': '1',
         'opened': {'entry_ns': '7', 'exit_ns': '8'}, 'last_return': None, 'sharer': {
             'function': None, 'module': None, 'module_loaded_at_end': None,
             'reason': 'stack-not-read'}}],
    'returned_before': [
        {'caller': {'function': 'planted_return', 'module': 'planted_mod',
                    'module_loaded_at_end': False, 'reason': 'named'},
         'calls': '2', 'pages': '4', 'failed_pages': '1',
         'first': {'entry_ns': None, 'exit_ns': '9007199254740993'},
         'last': {'entry_ns': '9007199254740994', 'exit_ns': '9007199254740995'}},
        {'caller': {'function': None, 'module': None, 'module_loaded_at_end': None,
                    'reason': 'stack-not-kept'},
         'calls': '0', 'pages': '0', 'failed_pages': '4', 'first': None, 'last': None}],
    'shared_pages': '515', 'returned_pages': '512', 'returned_unseen_pages': '4',
    'failed_unseen_pages': '5', 'crosscheck': 'differs',
    'crosscheck_reason': 'compared', 'crosscheck_pages': '-6'}
GUEST_FACTS = {
    'cpu_family': 'AuthenticAMD-25', 'hypervisor': None, 'ram_class_gib': '8',
    'options': {'swiotlb': 'force', 'mem_encrypt': 'not-set', 'iommu': 'pt',
                'kexec_load_disabled': '0'},
    'modules': ['planted_mod', 'virtio_net'], 'device_types': None,
    'consoles': [], 'crash_dump': 'armed'}


class OracleTests(unittest.TestCase):
    def test_oracle_and_program_seal_sharing_and_guest_facts_alike(self):
        source = ROOT / 'tests/fixtures/reader/exposure-030'
        plain = json.loads((source / 'session.json').read_text())
        for blocks in ({'sharing': SHARING}, {'guest_facts': GUEST_FACTS},
                       {'sharing': SHARING, 'guest_facts': GUEST_FACTS}):
            session = copy.deepcopy(plain)
            session['exposure'].update(copy.deepcopy(blocks))
            self.assertTrue(commit(session), 'the program seals it')
            commitment_matches(session)
            with tempfile.TemporaryDirectory() as tmp:
                shutil.copy(source / 'events.ndjson', tmp)
                (Path(tmp) / 'session.json').write_text(json.dumps(session))
                proc = subprocess.run([BIN, 'report', tmp], capture_output=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            for name, field, value in (('sharing', 'returned_pages', '511'),
                                       ('sharing', 'complete', True),
                                       ('guest_facts', 'hypervisor', 'kvm'),
                                       ('guest_facts', 'modules', ['virtio_net'])):
                if name not in blocks:
                    continue
                tamper = copy.deepcopy(session)
                tamper['exposure'][name][field] = value
                with self.assertRaisesRegex(ValueError, 'commitment digest'):
                    commitment_matches(tamper)
            for name in blocks:
                tamper = copy.deepcopy(session)
                del tamper['exposure'][name]
                with self.assertRaisesRegex(ValueError, 'commitment digest'):
                    commitment_matches(tamper)

    def test_the_commitment_is_the_digest_of_the_literal_file(self):
        """A file as a recorder writes it needs no table of the oracle."""
        for name in ('census-denied-040-synthetic', 'context-030-synthetic',
                     'context-timeline-synthetic'):
            with self.subTest(name=name):
                raw = (ROOT / 'tests/fixtures/reader' / name / 'session.json').read_bytes()
                session = json.loads(raw)
                sealed = session['capture']['commitment']
                bare = raw.rstrip(b'\n').replace(b',"commitment":"%s"' % sealed.encode(), b'', 1)
                self.assertEqual(hashlib.sha256(bare).hexdigest(), sealed)
                self.assertEqual(as_written(session), bare)

    def test_the_commitment_covers_every_part_of_a_session(self):
        session = authored_workload_boundary()
        self.assertIn(b'"readiness_ns":"9007199254740993"', as_written(session))
        commitment_matches(session)
        for mutate in (
            lambda s: s['workload_boundary']['receipt'].update(received_ns='9007199264741994'),
            lambda s: s['quality']['terminal'].update(reason='other terminal reason'),
            lambda s: s['capabilities']['pool-stats'].update(hooks=['other-hook']),
            lambda s: s['capabilities']['copy-actual'].update(hooks=['other-hook']),
            lambda s: s['capture']['filters'].update(matched=True),
            lambda s: s['capture'].update(end_reason='signal'),
            lambda s: s['sources'][0].update(ran=not s['sources'][0].get('ran', False)),
            lambda s: s.update(recorded_at='2026-01-01T00:00:00Z'),
            lambda s: s.update(synthetic=False),
        ):
            tamper = copy.deepcopy(session)
            mutate(tamper)
            with self.assertRaisesRegex(ValueError, 'commitment digest'):
                commitment_matches(tamper)

    def test_a_workload_out_of_order_is_rejected(self):
        session = authored_workload_boundary()
        recording.valid('session', session)
        workload_order(session)
        invalid = copy.deepcopy(session)
        invalid['workload_boundary']['receipt']['completion_earliest_ns'] = '09'
        with self.assertRaises(ValueError):
            recording.valid('session', invalid)
        invalid = copy.deepcopy(session)
        invalid['workload_boundary']['active_end_ns'] = invalid['capture']['window']['end_ns']
        with self.assertRaisesRegex(ValueError, 'workload horizon'):
            workload_order(invalid)
        invalid = copy.deepcopy(session)
        invalid['workload_boundary']['receipt']['received_ns'] = invalid['capture']['window']['end_ns']
        with self.assertRaisesRegex(ValueError, 'workload receipt'):
            workload_order(invalid)

    def test_native_replay_matches_independently_minted_pretty_session(self):
        session = authored_workload_boundary()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / 'events.ndjson').write_bytes(b'')
            meta = path / 'session.json'
            meta.write_text(json.dumps(session, indent=2))
            proc = subprocess.run([BIN, 'report', '--format', 'json', str(path)],
                                  capture_output=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            native = json.loads(proc.stdout)
            self.assertIs(native['synthetic'], True)
            commitment_matches(session)
            self.assertEqual(native['integrity']['verified_events'], '0')
            session['workload_boundary']['receipt']['received_ns'] = '9007199264741994'
            meta.write_text(json.dumps(session, indent=2))
            proc = subprocess.run([BIN, 'report', '--allow-partial', str(path)],
                                  capture_output=True, check=False)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn(b'commitment mismatch', proc.stderr)

    def test_source_quality_cannot_erase_loss_or_invent_coverage(self):
        cases = [
            ('quality-detail-counters', 'detail', {'loss_count': '0'}),
            ('quality-detail-counters', 'aggregate', {'loss_count': '0'}),
            ('sealed-complete', 'aggregate', {'status': 'complete_for_scope', 'loss_count': '0'}),
            ('sealed-complete', 'aggregate', {'status': 'complete_for_scope'}),
        ]
        for fixture, channel, change in cases:
            with self.subTest(fixture=fixture, channel=channel):
                path = ROOT / 'tests/fixtures/reader' / fixture
                for flags, code in [((), 0), (('--strict',), 4 if fixture == 'quality-detail-counters' else 0)]:
                    proc = subprocess.run([BIN, 'report', '--format', 'json',
                                           *flags, str(path)], capture_output=True)
                    self.assertEqual(proc.returncode, code, proc.stderr)
                    self.assertIsNone(run.check(path, code, proc.stdout, b'', strict=bool(flags)))
                    doc = json.loads(proc.stdout)
                    doc['quality'][channel].update(change)
                    self.assertIsNotNone(run.check(path, code, json.dumps(doc).encode(), b'', strict=bool(flags)))

    def test_rejects_parseable_but_false_reports(self):
        path = ROOT / 'tests/fixtures/reader/sealed-complete'
        proc = subprocess.run([BIN, 'report', '--format', 'json', str(path)], capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertIsNone(run.check(path, 0, proc.stdout, b''))
        mutations = [('empty', {})]
        for name, change in (
            ('arithmetic', lambda d: d['metrics'][0].update(value='999')),
            ('integrity', lambda d: d['integrity'].update(verified_bytes='0')),
            ('schema', lambda d: d.update(format='other')),
            ('quality', lambda d: d['quality']['detail'].update(loss_count='8')),
            ('identity', lambda d: d.update(session_id='other')),
            ('provenance', lambda d: d.update(synthetic=False)),
        ):
            bad = copy.deepcopy(doc)
            change(bad)
            mutations.append((name, bad))
        for name, bad in mutations:
            with self.subTest(mutation=name):
                self.assertIsNotNone(run.check(path, 0, json.dumps(bad).encode(), b''), name)

    def test_checkpoint_suffix_extent_and_quality_mutations_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            for name in ('session.json', 'events.ndjson'):
                shutil.copy(ROOT / 'tests/fixtures/reader/sealed-complete' / name, path)
            run.checkpoint(path)
            with (path / 'events.ndjson').open('ab') as stream:
                stream.write(b'unverified suffix')
            proc = subprocess.run([BIN, 'report', '--format', 'json',
                                   '--allow-partial', str(path)], capture_output=True)
            self.assertEqual(proc.returncode, 4, proc.stderr)
            self.assertIsNone(run.check(path, 4, proc.stdout, b'', allow_partial=True))
            doc = json.loads(proc.stdout)
            for field, value in [('status', 'verified'), ('unverified_bytes', '0'),
                                 ('verified_events', '99')]:
                bad = copy.deepcopy(doc)
                bad['integrity'][field] = value
                self.assertIsNotNone(run.check(path, 4, json.dumps(bad).encode(), b'', allow_partial=True))
            bad = copy.deepcopy(doc)
            bad['quality']['terminal']['status'] = 'complete_for_scope'
            self.assertIsNotNone(run.check(path, 4, json.dumps(bad).encode(), b'', allow_partial=True))
            self.assertIsNotNone(run.check(path, 0, proc.stdout, b'', allow_partial=True))
            self.assertIsNotNone(run.check(path, 4, proc.stdout, b''))

    def test_false_complete_claim_is_rejected(self):
        path = ROOT / 'tests/fixtures/reader/sealed-partial'
        proc = subprocess.run([BIN, 'report', '--format', 'json', str(path)], capture_output=True)
        self.assertEqual(proc.returncode, 0)
        doc = json.loads(proc.stdout)
        doc['verdict']['name'] = 'complete'
        self.assertIsNotNone(run.check(path, 0, json.dumps(doc).encode(), b''))


if __name__ == '__main__':
    unittest.main()
