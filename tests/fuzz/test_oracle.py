#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Negative controls for accepted-report validation; every input uses real replay."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest
import run
from report_oracle import canonical_commitment_v4, commitment_status

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests'))
from support.dev_input import binary
from support.seal import commit
BIN = binary(str(ROOT / 'build/memveil'))



def authored_workload_boundary():
    """A new synthetic empty-event control, not a relabelled measurement."""
    template = ROOT / 'tests/fixtures/reader/sealed-empty' / 'session.json'
    session = json.loads(template.read_text())
    assert session['synthetic']
    session.update(schema_version='0.3.4', session_id='synthetic-workload-oracle-v4')
    start = 2**53 + 1
    capture = session['capture']
    capture['window'] = {'start_ns': str(start), 'end_ns': str(start + 80_000_001)}
    capture['filters'] = {'matched': False}
    session['baseline'] = {
        'complete': True,
        'region_observations': [{'region_id': 'synthetic-region', 'state': 'private',
                                 'offset': '0', 'length': '4096',
                                 'address_space': 'guest_physical', 'provenance': 'sweep',
                                 'generation': 1}],
    }
    session['workload_boundary'] = {
        'version': '1', 'clock': 'guest_monotonic_active', 'supplier': 'local-controller',
        'readiness_ns': str(start), 'active_end_ns': str(start + 80_000_000),
        'requested_follow_up_ns': '10000000', 'rejected': False,
        'receipt': {'completion_earliest_ns': str(start + 9_000_000),
                    'completion_latest_ns': str(start + 10_000_000),
                    'received_ns': str(start + 10_001_000)},
    }
    capture['commitment'] = {'version': '4', 'algorithm': 'sha256'}
    canonical = canonical_commitment_v4(session).encode('utf-8')
    capture['commitment']['sealed_sha256'] = hashlib.sha256(canonical).hexdigest()
    return session


SHARING = {
    'complete': False, 'reason': 'records-lost',
    'ranges': [
        {'range_id': 'r-1', 'pages': '512', 'returned_pages': '512', 'failed_pages': '0',
         'opened': {'entry_ns': '0', 'exit_ns': '9007199254740993'},
         'last_return': {'entry_ns': '9007199254740994', 'exit_ns': '9007199254740995'},
         'sharer': {'function': 'planted_share', 'module': 'planted_mod',
                    'module_loaded_at_end': True, 'reason': 'named'}},
        {'range_id': 'r-2', 'pages': '3', 'returned_pages': '0', 'failed_pages': '1',
         'opened': {'entry_ns': '7', 'exit_ns': '8'}, 'last_return': None, 'sharer': None}],
    'shared_pages': '515', 'returned_pages': '512', 'returned_unseen_pages': '4',
    'failed_unseen_pages': '5', 'crosscheck': 'differs',
    'crosscheck_reason': 'compared', 'crosscheck_pages': '-6'}
GUEST_FACTS = {
    'cpu_family': 'AuthenticAMD-25', 'hypervisor': None, 'ram_class_gib': '8',
    'options': {'swiotlb': 'force', 'mem_encrypt': 'not-set', 'iommu': 'pt',
                'kexec_load_disabled': '0'},
    'modules': ['planted_mod', 'virtio_net'], 'device_types': None}


class OracleTests(unittest.TestCase):
    def test_oracle_and_program_seal_sharing_and_guest_facts_alike(self):
        source = ROOT / 'tests/fixtures/reader/lifetimes-combined-040-a'
        plain = json.loads((source / 'session.json').read_text())
        for blocks in ({'sharing': SHARING}, {'guest_facts': GUEST_FACTS},
                       {'sharing': SHARING, 'guest_facts': GUEST_FACTS}):
            session = copy.deepcopy(plain)
            session['exposure'].update(copy.deepcopy(blocks))
            self.assertTrue(commit(session), 'the program seals it')
            self.assertEqual(commitment_status(session), 'verified')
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
                    commitment_status(tamper)
            for name in blocks:
                tamper = copy.deepcopy(session)
                del tamper['exposure'][name]
                with self.assertRaisesRegex(ValueError, 'commitment digest'):
                    commitment_status(tamper)

    def test_v4_oracle_binds_workload_evidence_without_promoting_synthetic(self):
        session = authored_workload_boundary()
        operative = canonical_commitment_v4(session)
        self.assertIn('"readiness_ns":"9007199254740993"', operative)
        self.assertEqual(commitment_status(session), 'verified')

        for mutate in (
            lambda s: s['workload_boundary']['receipt'].update(received_ns='9007199264741994'),
            lambda s: s['baseline']['region_observations'][0].update(length='8192'),
            lambda s: s['quality']['baseline'].update(reason='other baseline reason'),
            lambda s: s['capabilities']['conversion_results'].update(hooks=['other-hook']),
            lambda s: s['capture']['filters'].update(matched=True),
            lambda s: (s.update(synthetic=False), s['capture'].update(mode='live')),
        ):
            tamper = copy.deepcopy(session)
            mutate(tamper)
            with self.assertRaisesRegex(ValueError, 'commitment digest'):
                commitment_status(tamper)

        invalid = copy.deepcopy(session)
        invalid['workload_boundary']['receipt']['completion_earliest_ns'] = '09'
        with self.assertRaisesRegex(ValueError, 'workload canonical'):
            canonical_commitment_v4(invalid)
        invalid = copy.deepcopy(session)
        invalid['workload_boundary']['active_end_ns'] = invalid['capture']['window']['end_ns']
        with self.assertRaisesRegex(ValueError, 'workload horizon'):
            canonical_commitment_v4(invalid)

    def test_v4_copy_capability_binding_is_optional_and_exact(self):
        session = authored_workload_boundary()
        unbound = canonical_commitment_v4(session)
        session['capabilities']['copy_bytes'].update(
            status='verified', reason='synthetic executed-copy source',
            hooks=['fentry:swiotlb_bounce'])
        self.assertEqual(canonical_commitment_v4(session), unbound)
        self.assertEqual(commitment_status(session), 'verified')
        session['capture']['copy_capability_binding'] = '1'
        bound = canonical_commitment_v4(session)
        self.assertNotEqual(bound, unbound)
        session['capture']['commitment']['sealed_sha256'] = hashlib.sha256(bound.encode()).hexdigest()
        self.assertEqual(commitment_status(session), 'verified')
        session['capabilities']['copy_bytes']['hooks'].append('other-hook')
        with self.assertRaisesRegex(ValueError, 'commitment digest'):
            commitment_status(session)

    def test_v4_native_replay_matches_independently_minted_pretty_session(self):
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
            self.assertEqual(native['integrity']['commitment'], commitment_status(session))
            self.assertEqual(native['integrity']['verified_events'], '0')
            session['workload_boundary']['receipt']['received_ns'] = '9007199264741994'
            meta.write_text(json.dumps(session, indent=2))
            proc = subprocess.run([BIN, 'report', '--allow-partial', str(path)],
                                  capture_output=True, check=False)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn(b'commitment mismatch', proc.stderr)


    @unittest.skipUnless(importlib.util.find_spec("jsonschema") and importlib.util.find_spec("referencing"),
                         "optional workload schema validation package not installed")
    def test_workload_schema_mode_preserves_legacy_refusal_and_native_seal(self):
        session = authored_workload_boundary()
        validator = [sys.executable, "-B", str(ROOT / "tools/validate-schemas")]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "events.ndjson").write_bytes(b"")
            metadata = path / "session.json"
            metadata.write_text(json.dumps(session, indent=2))
            command = [*validator, "--check-workload", str(path), "--memveil", BIN]
            checked = subprocess.run(command, capture_output=True, check=False)
            self.assertEqual(checked.returncode, 0, (checked.stdout, checked.stderr))
            legacy = subprocess.run([*validator, str(path)], capture_output=True, check=False)
            self.assertEqual(legacy.returncode, 1)
            self.assertIn(b"use tools/validate-schemas --check-workload", legacy.stdout)
            invalid = copy.deepcopy(session)
            invalid["workload_boundary"]["clock"] = "guest_boottime"
            modified = copy.deepcopy(session)
            marker = modified["workload_boundary"]
            marker["active_end_ns"] = str(int(marker["active_end_ns"]) - 1)
            for record, reason in ((invalid, b"schema-disagreement"), (modified, b"commitment mismatch")):
                metadata.write_text(json.dumps(record, indent=2))
                report = subprocess.run(command, capture_output=True, check=False)
                self.assertEqual(report.returncode, 1, (report.stdout, report.stderr))
                self.assertIn(reason, report.stdout)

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
            ('schema', lambda d: d.update(unrecognized=True)),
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
