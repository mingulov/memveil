# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline protocol tests; never boot a guest or attach a probe."""
import importlib.util
import os
from pathlib import Path
import sys
import pytest
sys.path.insert(0, str(Path(__file__).parent))
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'tests/support'))


def api():
    assert importlib.util.find_spec('live_campaign'), 'live campaign runner missing'
    import live_campaign
    return live_campaign


def measured(seconds=60, start=0):
    return {'workload': {'elapsed_seconds': seconds,
            'window': {'start_ns': str(start * 10**9), 'end_ns': str((start + seconds) * 10**9)},
            'metrics': {kind: {'completed_units': '1'} for kind in ('block', 'network')}}}


def test_soak_durations_do_not_shrink():
    m = api()
    assert m.SOAK_SECONDS >= 1800
    assert m.POOL_SECONDS > 4200


def test_top_and_record_are_separate_and_paired():
    m = api()
    schedule = m.schedule()
    for mode in ('attempt-record-summary', 'live-top-1s', 'journal-summary', 'journal-callers-detail'):
        pairs = [pair for pair in schedule if pair[0] == mode]
        assert len(pairs) >= 5
    top = m.product_command('/usr/bin/memveil', 'live-top-1s', '/tmp/owned', 60)
    assert top[1] == 'top' and top[top.index('--interval') + 1] == '1s'
    plain = m.product_command('/usr/bin/memveil', 'journal-summary', '/tmp/owned', 60)
    detail = m.product_command('/usr/bin/memveil', 'journal-callers-detail', '/tmp/owned', 60)
    assert '--journal-callers' not in plain and '--journal-callers' in detail


@pytest.mark.parametrize('mode', ['overhead', 'soak', 'pool'])
def test_host_without_deb_refuses(monkeypatch, mode):
    m = api()
    monkeypatch.setenv('MEMVEIL_VM_LIVE_SOAK', '1')
    monkeypatch.setenv('MEMVEIL_VM_PERF', '1')
    monkeypatch.delenv('MV_DEB', raising=False)
    def no_spawn(*args, **kwargs): raise AssertionError('host refused before spawning')
    monkeypatch.setattr(m.subprocess, 'run', no_spawn)
    monkeypatch.setattr(m.subprocess, 'Popen', no_spawn)
    with pytest.raises(ValueError, match='need --deb/MV_DEB'):
        m.host(mode)
    with pytest.raises(ValueError, match='need --deb/MV_DEB'):
        m.host(mode, deb=None, opts={})


def test_host_rejects_unknown_mode():
    with pytest.raises(ValueError, match='unknown'):
        api().host('nope')


def test_unarmed_soak_77(monkeypatch):
    monkeypatch.delenv('MEMVEIL_VM_LIVE_SOAK', raising=False)
    monkeypatch.delenv('MEMVEIL_VM_PERF', raising=False)
    with pytest.raises(SystemExit) as caught:
        api().host('soak')
    assert caught.value.code == 77


def _dev_arming_env(monkeypatch):
    monkeypatch.delenv('MEMVEIL_VM_LIVE_SOAK', raising=False)
    monkeypatch.delenv('MEMVEIL_VM_PERF', raising=False)


def test_guest_marker_single_sourced():
    import pool_read_oracle
    m = api()
    assert m.GUEST_MARKER == pool_read_oracle.GUEST_MARKER
    assert m.GUEST_MARKER == 'memveil_live_guest'


def test_host_arming_is_per_mode(monkeypatch):
    m = api()
    assert m.ARMED_VARS == {'overhead': 'MEMVEIL_VM_PERF',
                            'soak': 'MEMVEIL_VM_LIVE_SOAK',
                            'pool': 'MEMVEIL_VM_LIVE_SOAK'}
    _dev_arming_env(monkeypatch)
    monkeypatch.setenv('MEMVEIL_VM_LIVE_SOAK', '1')
    with pytest.raises(SystemExit) as caught:
        m.host('overhead')
    assert caught.value.code == 77
    monkeypatch.delenv('MEMVEIL_VM_LIVE_SOAK')
    monkeypatch.setenv('MEMVEIL_VM_PERF', '1')
    with pytest.raises(SystemExit) as caught:
        m.host('soak')
    assert caught.value.code == 77
    with pytest.raises(SystemExit) as caught:
        m.host('pool')
    assert caught.value.code == 77


def _dev_host_env(monkeypatch, tmp_path, armed='MEMVEIL_VM_PERF'):
    """Armed host env with a stubbed build record and guest spawn."""
    from types import SimpleNamespace
    m = api()
    _dev_arming_env(monkeypatch)
    monkeypatch.setenv(armed, '1')
    monkeypatch.setattr(m, 'ROOT', tmp_path)
    build = {'source_commit': 'a' * 40, 'tree_clean': True,
             'deb_sha256': 'b' * 64}
    monkeypatch.setattr(m, 'campaign_build', lambda deb: build)
    calls = []
    def fake_guest(cmd, timeout):
        calls.append((list(cmd), timeout))
        return SimpleNamespace(returncode=1, stdout='', stderr='')
    monkeypatch.setitem(sys.modules, 'test_attempt_capture',
                        SimpleNamespace(gate_prefix=lambda: (['true'], None)))
    monkeypatch.setitem(sys.modules, 'vm_process',
                        SimpleNamespace(run_owned_guest=fake_guest))
    return m, build, calls


def test_host_overhead_armed_via_perf_flag(monkeypatch, tmp_path):
    m, build, calls = _dev_host_env(monkeypatch, tmp_path)
    with pytest.raises(ValueError, match='guest campaign failed'):
        m.host('overhead', deb='dev.deb')
    assert len(calls) == 1
    assert calls[0][1] == m.TIMEOUTS['overhead']
    assert 'overhead' in calls[0][0][-1]
    assert '--build' in calls[0][0][-1]


@pytest.mark.parametrize('evil', ['x"y', 'o$(touch_x)', 'x;y',
                                 'x y'])
def test_host_rewritten_out_refused_before_boot(monkeypatch,
                                                tmp_path, evil):
    m, build, calls = _dev_host_env(monkeypatch, tmp_path)
    with pytest.raises(ValueError, match='launcher shell'):
        m.host('overhead', deb='dev.deb',
               opts={'out': str(tmp_path / evil)})
    assert calls == []
    assert not (tmp_path / evil).exists()


def test_host_honest_out_reaches_boot(monkeypatch, tmp_path):
    m, build, calls = _dev_host_env(monkeypatch, tmp_path)
    with pytest.raises(ValueError, match='guest campaign failed'):
        m.host('overhead', deb='dev.deb',
               opts={'out': str(tmp_path / 'ev')})
    assert len(calls) == 1


def test_host_rewritten_tmpdir_refused_before_boot(monkeypatch,
                                                   tmp_path):
    import tempfile
    m, build, calls = _dev_host_env(monkeypatch, tmp_path)
    hostile = tmp_path / 't"mp'
    hostile.mkdir()
    monkeypatch.setenv('TMPDIR', str(hostile))
    monkeypatch.setattr(tempfile, 'tempdir', None)
    with pytest.raises(ValueError, match='launcher shell'):
        m.host('overhead', deb='dev.deb')
    assert calls == []


@pytest.mark.parametrize('returncode', [1, 2, 3, 4, -9])
def test_attach_or_capture_refusal_is_failure(returncode):
    with pytest.raises(ValueError, match='exit'):
        api().require_product_exit(returncode)


def test_no_workload_or_short_duration_cannot_pass():
    m = api()
    with pytest.raises(ValueError): m.validate_duration(1800, 1799, 10, 10)
    with pytest.raises(ValueError): m.validate_duration(1800, 1800, 0, 10)
    with pytest.raises(ValueError): m.validate_duration(1800, 1800, 10, 0)


def test_soak_clock_excludes_nonworkload(monkeypatch):
    m = api()
    monkeypatch.setattr(m, 'SOAK_SECONDS', 900)
    clock = [0]
    result = {'legs': []}
    def one(mode, seconds, pool=False):
        before = clock[0]
        clock[0] += seconds + 60
        observation = measured(seconds, before)
        result['legs'].append(observation)
        return observation
    monkeypatch.setattr(m.time, 'monotonic', lambda: clock[0])
    m.run_soak(one, result)
    assert len(result['legs']) == 16
    assert result['mixed_seconds'] == 900
    assert result['campaign_seconds_before_pool'] == 1800
    with pytest.raises(ValueError):
        m.validate_duration(1800, result['mixed_seconds'], 1, 1)


def test_pool_requires_periodic_proof(tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace
    m = api()
    quality = {key: {'status': 'complete_for_scope', 'loss_count': '0'}
               for key in ('detail', 'aggregate', 'correlation', 'baseline', 'terminal')}
    quality['terminal'] = {'status': 'partial', 'loss_count': None}
    (tmp_path / 'session.json').write_text(json.dumps(
        {'quality': quality, 'stop': {'outcome': 'partial', 'reason': 'quiescence unproven'}}))
    events = [{'kind': 'pool_sample', 'ts_ns': '0'}, {'kind': 'bounce_attempt', 'ts_ns': '1'},
              {'kind': 'pool_sample', 'ts_ns': str(4260 * 10**9)}]
    (tmp_path / 'events.ndjson').write_text(''.join(json.dumps(event) + '\n' for event in events))
    monkeypatch.setattr(m.subprocess, 'run', lambda *a, **k: SimpleNamespace(returncode=0, stdout=b'{"integrity":{"status":"verified"},"verdict":{"name":"partial_known_loss","loss_ratio_bps":"0"}}'))
    with pytest.raises(ValueError, match='pool'):
        m.capture_facts('/unused', tmp_path, True, {'records': [], 'errors': [], 'cleanup': 'detached'},
                        measured(4260)['workload']['window'], str(4261 * 10**9))


def test_capture_facts_asserts_live_verdict(tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace
    m = api()
    quality = {key: {'status': 'complete_for_scope', 'loss_count': '0'}
               for key in ('detail', 'aggregate', 'correlation', 'baseline', 'terminal')}
    quality['terminal'] = {'status': 'partial', 'loss_count': None}
    (tmp_path / 'session.json').write_text(json.dumps(
        {'quality': quality, 'stop': {'outcome': 'partial', 'reason': 'quiescence unproven'}}))
    (tmp_path / 'events.ndjson').write_text(json.dumps({'kind': 'bounce_attempt', 'ts_ns': '1'}) + '\n')
    seen = []
    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return SimpleNamespace(returncode=0, stdout=json.dumps(
            {'integrity': {'status': 'verified'},
             'verdict': {'name': 'partial_known_loss', 'loss_ratio_bps': '0'}}).encode())
    monkeypatch.setattr(m.subprocess, 'run', fake_run)
    facts = m.capture_facts('/unused', tmp_path)
    assert facts['kinds'] == {'bounce_attempt': '1'}
    assert seen and '--strict' not in seen[0] and 'report' in seen[0]
    def fake_lossy(cmd, **kwargs):
        return SimpleNamespace(returncode=0, stdout=json.dumps(
            {'integrity': {'status': 'verified'},
             'verdict': {'name': 'partial_unknown_loss', 'loss_ratio_bps': '0'}}).encode())
    monkeypatch.setattr(m.subprocess, 'run', fake_lossy)
    with pytest.raises(ValueError, match='verdict differs'):
        m.capture_facts('/unused', tmp_path)
    def fake_complete(cmd, **kwargs):
        return SimpleNamespace(returncode=0, stdout=json.dumps(
            {'integrity': {'status': 'verified'},
             'verdict': {'name': 'complete', 'loss_ratio_bps': '0'}}).encode())
    monkeypatch.setattr(m.subprocess, 'run', fake_complete)
    assert m.capture_facts('/unused', tmp_path)['kinds'] == {'bounce_attempt': '1'}


def test_quiescence_only_bound_accepts_live_stop():
    m = api()
    live = {'outcome': 'partial', 'reason': 'quiescence unproven',
            'admission_closed': True, 'quiescence_observed': False,
            'drain_completed': True, 'submit_after_drain': False,
            'busy_at_drain': False, 'counters_valid': True,
            'elapsed_ms': '101', 'budget_ms': '5000',
            'late_submits_drained': '0', 'in_flight_at_close': '0'}
    assert m._stop_is_quiescence_only(live) is True
    for key, bad in [('outcome', 'complete'), ('admission_closed', False),
                     ('quiescence_observed', True), ('drain_completed', False),
                     ('submit_after_drain', True), ('busy_at_drain', True),
                     ('counters_valid', False), ('elapsed_ms', '5001'),
                     ('late_submits_drained', '1'), ('budget_ms', 'x'),
                     ('in_flight_at_close', None)]:
        tampered = dict(live, **{key: bad})
        assert m._stop_is_quiescence_only(tampered) is False, key
    assert m._stop_is_quiescence_only({}) is False
    assert m._stop_is_quiescence_only(None) is False


def test_host_verifier_bounds_terminal_partial():
    import json
    m = api()
    leg, files = _overhead_product_leg(0, 'attempt-record-summary', 0)
    stop = {'outcome': 'partial', 'reason': 'quiescence unproven',
            'admission_closed': True, 'quiescence_observed': False,
            'drain_completed': True, 'submit_after_drain': False,
            'busy_at_drain': False, 'counters_valid': True,
            'elapsed_ms': '101', 'budget_ms': '5000',
            'late_submits_drained': '0', 'in_flight_at_close': '0'}
    session = {'quality': dict(leg['capture']['quality']), 'stop': stop}
    session['quality']['terminal'] = {'status': 'partial', 'loss_count': None}
    session_bytes = json.dumps(session).encode()
    events_bytes = files['events.ndjson']
    leg['capture'] = _campaign_capture(session_bytes, events_bytes, {'bounce_attempt': '3'})
    leg['capture']['quality'] = session['quality']
    leg['capture']['stop'] = stop
    decoded = {'session.json': session_bytes, 'events.ndjson': events_bytes}
    m._verify_leg_content(0, leg, decoded)
    stop['busy_at_drain'] = True
    session_bytes = json.dumps(session).encode()
    leg['capture'] = _campaign_capture(session_bytes, events_bytes, {'bounce_attempt': '3'})
    leg['capture']['quality'] = session['quality']
    leg['capture']['stop'] = stop
    decoded = {'session.json': session_bytes, 'events.ndjson': events_bytes}
    with pytest.raises(ValueError, match='unbounded'):
        m._verify_leg_content(0, leg, decoded)


def test_signal_latch_shape_is_exact():
    m = api()
    good = {'status': 'partial', 'loss_count': '1', 'reason': m._DETAIL_SIGNAL_LATCH_REASON}
    assert m._detail_is_single_signal_latch(good) is True
    dropped = m._DETAIL_SIGNAL_LATCH_REASON.replace('dropped=(0)', 'dropped=(1)').replace(
        'detail loss 1', 'detail loss 2')
    for bad in [{'status': 'complete_for_scope', 'loss_count': '1',
                 'reason': m._DETAIL_SIGNAL_LATCH_REASON},
                {'status': 'partial', 'loss_count': '2',
                 'reason': m._DETAIL_SIGNAL_LATCH_REASON.replace('detail loss 1', 'detail loss 2')},
                {'status': 'partial', 'loss_count': 1,
                 'reason': m._DETAIL_SIGNAL_LATCH_REASON},
                {'status': 'partial', 'loss_count': '1', 'reason': dropped},
                {'status': 'partial', 'loss_count': '1',
                 'reason': m._DETAIL_SIGNAL_LATCH_REASON + '; extra'},
                {'status': 'partial', 'loss_count': '1', 'reason': ''},
                {}, None, 'detail loss 1']:
        assert m._detail_is_single_signal_latch(bad) is False, bad


def test_capture_facts_admits_single_signal_latch(tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace
    m = api()
    quality = {key: {'status': 'complete_for_scope', 'loss_count': '0'}
               for key in ('detail', 'aggregate', 'correlation', 'baseline', 'terminal')}
    quality['terminal'] = {'status': 'partial', 'loss_count': None}
    quality['detail'] = {'status': 'partial', 'loss_count': '1',
                         'reason': m._DETAIL_SIGNAL_LATCH_REASON}
    (tmp_path / 'session.json').write_text(json.dumps(
        {'quality': quality, 'stop': {'outcome': 'partial', 'reason': 'quiescence unproven'}}))
    (tmp_path / 'events.ndjson').write_text(json.dumps({'kind': 'bounce_attempt', 'ts_ns': '1'}) + '\n')
    monkeypatch.setattr(m.subprocess, 'run', lambda *a, **k: SimpleNamespace(
        returncode=0, stdout=b'{"integrity":{"status":"verified"},"verdict":{"name":"partial_known_loss","loss_ratio_bps":"0"}}'))
    assert m.capture_facts('/unused', tmp_path)['kinds'] == {'bounce_attempt': '1'}
    quality['detail'] = {'status': 'partial', 'loss_count': '1',
                         'reason': m._DETAIL_SIGNAL_LATCH_REASON.replace(
                             'signal_omitted=(1)', 'signal_omitted=(0)').replace(
                             'dropped=(0)', 'dropped=(1)')}
    (tmp_path / 'session.json').write_text(json.dumps(
        {'quality': quality, 'stop': {'outcome': 'partial', 'reason': 'quiescence unproven'}}))
    with pytest.raises(ValueError, match='channel loss'):
        m.capture_facts('/unused', tmp_path)


def test_host_verifier_admits_single_signal_latch():
    import json
    m = api()
    leg, files = _overhead_product_leg(0, 'attempt-record-summary', 0)
    quality = dict(leg['capture']['quality'])
    quality['detail'] = {'status': 'partial', 'loss_count': '1',
                         'reason': m._DETAIL_SIGNAL_LATCH_REASON}
    session = {'quality': quality, 'stop': leg['capture']['stop']}
    session_bytes = json.dumps(session).encode()
    events_bytes = files['events.ndjson']
    leg['capture'] = _campaign_capture(session_bytes, events_bytes, {'bounce_attempt': '3'})
    leg['capture']['quality'] = quality
    decoded = {'session.json': session_bytes, 'events.ndjson': events_bytes}
    m._verify_leg_content(0, leg, decoded)


def test_live_top_requires_cadence():
    m = api()
    window = measured()['workload']['window']
    with pytest.raises(ValueError, match='refresh'):
        m.validate_top_refreshes([str(int(v * 10**9)) for v in (1, 1.000001)], window)
    m.validate_top_refreshes([str(int((i + (.1 if i % 2 else -.1)) * 10**9))
                              for i in range(1, 60)], window)


@pytest.mark.parametrize('ticks', [list(range(-60, 0)),
                                  list(range(1, 20)) + list(range(40, 60)),
                                  [i / 1000 for i in range(60)]])
def test_live_top_rejects_bursts_gaps_and_outside_window(ticks):
    with pytest.raises(ValueError, match='refresh'):
        api().validate_top_refreshes([str(int(v * 10**9)) for v in ticks], measured()['workload']['window'])


def test_collector_output_retains_only_readiness_and_refresh_times():
    import io
    observed = {'ready': False, 'refresh_ns': [], 'error': None}
    api().observe_output(io.BytesIO(b'native raw secret diagnostic\nready session=allowlisted\n--- refresh 1\n--- refresh 2\n'), observed)
    assert observed['ready'] and len(observed['refresh_ns']) == 2
    assert 'secret' not in str(observed)


def paired_run():
    return {'valid': True, 'counts_ok': True, 'throughput': 100.0, 'p99': 5.0}


def test_journal_rows_need_capability():
    m = api()
    calls = []
    def one(mode, seconds):
        calls.append(mode)
        return {'workload': {'elapsed_seconds': seconds,
                'window': {'start_ns': '0', 'end_ns': str(seconds * 10**9)},
                'metrics': {kind: dict(paired_run()) for kind in ('block', 'network')}}}
    result = {'comparisons': []}
    m.run_overhead(one, result, admit=lambda mode: (False, 'conversion-journal not admitted'))
    skips = [row for row in result['comparisons'] if row['status'] == 'SKIP']
    assert len(skips) == 4
    assert all(row['reason'] for row in skips)
    assert {row['mode'] for row in skips} == {'journal-summary', 'journal-callers-detail'}
    assert 'journal-summary' not in calls and 'journal-callers-detail' not in calls
    assert len(calls) == 20
    m.require_campaign_targets(result['comparisons'])
    admitted, calls2 = {'comparisons': []}, []
    def run(mode, seconds):
        calls2.append(mode)
        return one(mode, seconds)
    m.run_overhead(run, admitted, admit=lambda mode: (True, ''))
    assert len(admitted['comparisons']) == 8
    assert all(row['status'] == 'PASS' for row in admitted['comparisons'])
    assert len(calls2) == 40
    with pytest.raises(ValueError):
        m.require_campaign_targets([{'mode': 'journal-summary', 'metric': 'block',
                                     'status': 'SKIP', 'reason': ''}])
    with pytest.raises(ValueError):
        m.require_campaign_targets([{'mode': 'attempt-record-summary', 'metric': 'block',
                                     'status': 'SKIP', 'reason': 'unsupported'}])


def test_admitted_journal_detail_fail_refuses_campaign():
    m = api()
    def one(mode, seconds):
        return {'workload': {'elapsed_seconds': seconds,
                'window': {'start_ns': '0', 'end_ns': str(seconds * 10**9)},
                'metrics': {kind: dict(paired_run()) for kind in ('block', 'network')}}}
    result = {'comparisons': []}
    m.run_overhead(one, result, admit=lambda mode: (True, ''))
    assert len(result['comparisons']) == 8
    assert all(row['target_required'] for row in result['comparisons'])
    detail = [row for row in result['comparisons'] if row['mode'] == 'journal-callers-detail']
    assert len(detail) == 2
    detail[0]['status'] = 'FAIL'
    with pytest.raises(ValueError, match='target failed'):
        m.require_campaign_targets(result['comparisons'])


def test_journal_admission_maps_doctor_verdicts(tmp_path):
    m = api()
    for code in (0, 3, 1, 2):
        script = tmp_path / ('doctor%d' % code)
        script.write_text('#!/bin/sh\nexit %d\n' % code)
        script.chmod(0o755)
    assert m.journal_admission(tmp_path / 'doctor0') == (True, '')
    admitted, reason = m.journal_admission(tmp_path / 'doctor3')
    assert admitted is False and 'conversion-journal' in reason
    with pytest.raises(ValueError):
        m.journal_admission(tmp_path / 'doctor1')
    # An unknown capability (doctor exit 2) is a failure,
    # never an admission decline.
    with pytest.raises(ValueError):
        m.journal_admission(tmp_path / 'doctor2')


@pytest.mark.parametrize('failure', ['product', 'report', 'cleanup'])
def test_failure_retains_capture(tmp_path, monkeypatch, failure):
    import json
    m = api()
    local, export = tmp_path / 'local', tmp_path / 'export'
    local.mkdir(); export.mkdir()
    error = m.ProductExit(3) if failure == 'product' else ValueError(failure + ' failed')
    def fail(binary, disk, mode, work, seconds, pool=False, observation=None, **kwargs):
        capture = work / 'capture'
        capture.mkdir()
        (capture / 'checkpoint.json').write_text('{"synthetic":true}')
        (capture / 'events.ndjson').write_text('')
        observation['product_exit'] = 3 if failure == 'product' else 0
        observation['output'] = {'ready': True}
        raise error
    monkeypatch.setattr(m, 'leg', fail)
    with pytest.raises(type(error)) as caught:
        m.record_leg('/unused', '/unused', 'attempt-record-summary', 60, False, local, export, 0)
    assert caught.value is error
    assert (local / 'leg-0/capture/checkpoint.json').exists()
    assert (export / 'failed-0/capture/checkpoint.json').exists()
    receipt = json.loads((local / 'leg-0/observations.json').read_text())
    assert receipt['status'] == 'FAIL' and receipt['output']['ready']
    assert receipt['product_exit'] == (3 if failure == 'product' else 0)


def test_export_failure_keeps_original_product_exit_and_local_capture(tmp_path, monkeypatch):
    import json
    m = api()
    local, export = tmp_path / 'local', tmp_path / 'export'
    local.mkdir(); export.mkdir()
    def fail(binary, disk, mode, work, seconds, pool=False, observation=None, **kwargs):
        (work / 'capture').mkdir()
        (work / 'capture/checkpoint.json').write_text('{"synthetic":true}')
        observation['product_exit'] = 3
        raise m.ProductExit(3)
    monkeypatch.setattr(m, 'leg', fail)
    monkeypatch.setattr(m, 'retain_capture', lambda *a: (_ for _ in ()).throw(OSError('export failed')))
    with pytest.raises(m.ProductExit) as caught:
        m.record_leg('/unused', '/unused', 'attempt-record-summary', 60, False, local, export, 0)
    assert caught.value.product_exit == 3
    assert (local / 'leg-0/capture/checkpoint.json').exists()
    receipt = json.loads((local / 'leg-0/observations.json').read_text())
    assert receipt['product_exit'] == 3 and receipt['export_error']


def test_cleanup_failure_does_not_replace_primary_product_failure(tmp_path, monkeypatch):
    m = api()
    monkeypatch.setattr(m, 'inventory', lambda: {})
    monkeypatch.setattr(m, 'workload', lambda *a, **k: (_ for _ in ()).throw(m.ProductExit(3)))
    monkeypatch.setattr(m, 'settled', lambda *a: (_ for _ in ()).throw(ValueError('cleanup failed')))
    observation = {}
    with pytest.raises(m.ProductExit) as caught:
        m.leg('/unused', '/unused', 'off', tmp_path, 60, observation=observation)
    assert caught.value.product_exit == 3
    assert observation['cleanup_errors']


def test_failure_export_refuses_alias_without_deleting_foreign_file(tmp_path):
    m = api()
    work = tmp_path / 'work'; work.mkdir()
    (work / 'capture').mkdir()
    foreign = tmp_path / 'foreign'; foreign.write_text('preserve')
    (work / 'capture/checkpoint.json').symlink_to(foreign)
    with pytest.raises((ValueError, OSError)):
        m.retain_capture(work, tmp_path / 'export')
    assert foreign.read_text() == 'preserve'


@pytest.mark.parametrize('refreshes,accept', [([1, 1.000001], False), (list(range(1, 60)), True)])
def test_real_leg_applies_measured_top_cadence_guard(tmp_path, monkeypatch, refreshes, accept):
    import io
    m = api()
    class Process:
        pid = 123
        stdout = io.BytesIO()
        returncode = None
        def poll(self): return self.returncode
        def send_signal(self, signal): self.returncode = 0
        def wait(self, timeout): return self.returncode
    process = Process()
    def output(stream, observed, *args):
        observed.update(ready=True, refresh_ns=[str(int(tick * 10**9)) for tick in refreshes])
    monkeypatch.setattr(m, 'inventory', lambda: {})
    monkeypatch.setattr(m, 'settled', lambda before: {})
    monkeypatch.setattr(m, 'observe_output', output)
    monkeypatch.setattr(m, 'workload', lambda *args, **kwargs: measured()['workload'])
    monkeypatch.setattr(m, 'capture_facts', lambda *args: {})
    monkeypatch.setattr(m.subprocess, 'Popen', lambda *args, **kwargs: process)
    if accept:
        assert m.leg('/unused', '/unused', 'live-top-1s', tmp_path, 60)['product_exit'] == 0
    else:
        with pytest.raises(ValueError, match='refresh'):
            m.leg('/unused', '/unused', 'live-top-1s', tmp_path, 60)


def test_workload_oracle_rejects_short_io_and_packet_loss():
    m = api()
    assert m.completed_units('block', b'', b'16777216 bytes (17 MB) copied, 1 s', False) == 16777216
    assert m.completed_units('network', b'32 packets transmitted, 32 received, 0% packet loss', b'', False) == 32
    for kind, out, err in [('block', b'', b'1024 bytes (1 KB) copied, 1 s'),
                            ('network', b'32 packets transmitted, 1 received, 97% packet loss', b'')]:
        with pytest.raises(ValueError): m.completed_units(kind, out, err, False)


@pytest.mark.parametrize('field,value', [('token', '../foreign'), ('guest_boot', 'host'),
    ('serial', 'foreign'), ('sectors', 1), ('mac', '52:54:00:00:00:00'), ('mounted', True),
    ('cmdline', [])])
def test_guest_ownership_is_required_before_mutation(field, value):
    values = dict(token='0123456789abcdef', cmdline=['swiotlb=force', 'memveil_live_guest=0123456789abcdef'],
                  guest_boot='guest', host_boot='host', serial='mv-0123456789abcdef', sectors=131072,
                  mac='52:54:00:ab:cd:ef', mounted=False)
    api().validate_guest_identity(**values)
    values[field] = value
    with pytest.raises(ValueError): api().validate_guest_identity(**values)


def _campaign_metric(units, seconds):
    # Honest cached values derive from the retained bytes
    # through the verifier's own re-derivation, so the
    # fixture can never drift from the re-derivation rule.
    derived = api().rederived_metric(
        {'start_ns': '0', 'end_ns': str(seconds * 10**9)},
        {'completed_units': units, 'operation_seconds': [0.5]})
    return {'valid': True, 'counts_ok': True,
            'throughput': derived['throughput'], 'p99': derived['p99'],
            'completed_units': units, 'operation_seconds': [0.5]}


def _campaign_window(start_ns, seconds):
    return {'elapsed_seconds': float(seconds),
            'window': {'start_ns': str(start_ns),
                       'end_ns': str(start_ns + seconds * 10**9)},
            'metrics': {'block': _campaign_metric('16777216', seconds),
                        'network': _campaign_metric('32', seconds)},
            'samples': [{'elapsed_monotonic_ns': str(start_ns), 'rss_kib': '1024',
                         'fd_count': '8', 'map_memlock_bytes': {}}]}


def _campaign_quality():
    return {key: {'status': 'complete_for_scope', 'loss_count': '0'}
            for key in ('detail', 'aggregate', 'correlation', 'baseline', 'terminal')}


def _campaign_capture(session_bytes, events_bytes, kinds):
    import hashlib
    return {'quality': _campaign_quality(), 'stop': {}, 'kinds': kinds,
            'session_sha256': hashlib.sha256(session_bytes).hexdigest(),
            'events_sha256': hashlib.sha256(events_bytes).hexdigest()}


def _campaign_retained(session_bytes, events_bytes):
    import hashlib
    return {'session.json': {'bytes': str(len(session_bytes)),
                             'sha256': hashlib.sha256(session_bytes).hexdigest(),
                             'truncated': False},
            'events.ndjson': {'bytes': str(len(events_bytes)),
                              'sha256': hashlib.sha256(events_bytes).hexdigest(),
                              'truncated': False}}


def _pool_leg():
    import json
    session_bytes = json.dumps({'quality': _campaign_quality(), 'stop': {}}).encode()
    samples = [str(tick * 1025000000) for tick in range(4150)]
    events = ''.join(json.dumps({'kind': 'pool_sample', 'ts_ns': tick}) + '\n'
                     for tick in samples)
    events += json.dumps({'kind': 'bounce_attempt', 'ts_ns': '1'}) + '\n'
    events_bytes = events.encode()
    records = []
    for field in ('used', 'capacity'):
        for tick in range(4261):
            records.append({'field': field, 'returned_bytes': '3',
                            'received_ns': str(tick * 10**9)})
    leg = {'ordinal': '0', 'mode': 'attempt-record-summary', 'status': 'PASS',
           'bpf_before': {}, 'bpf_after': {}, 'product_exit': 0, 'cleanup_errors': [],
           'output': {'ready': True, 'refresh_ns': [], 'error': None},
           'warmup': _campaign_window(0, 10),
           'workload': _campaign_window(0, 4261),
           'stop_signal_ns': str(4262 * 10**9),
           'pool_oracle': {'records': records, 'errors': [], 'cleanup': 'detached'},
           'capture': _campaign_capture(
               session_bytes, events_bytes,
               {'pool_sample': '4150', 'bounce_attempt': '1'}),
           'retained_capture': _campaign_retained(session_bytes, events_bytes),
           'retained_verification': 'verified-capture'}
    return leg, {'session.json': session_bytes, 'events.ndjson': events_bytes}


def _write_export_leg(export, ordinal, leg, files):
    slot = export / ('completed-' + str(ordinal))
    (slot / 'capture').mkdir(parents=True)
    for name, data in files.items():
        (slot / 'capture' / name).write_bytes(data)
    api().write_observations(slot / 'observations.json', leg)


def _write_campaign(export, build, mode, legs, comparisons, extra=None):
    import json
    m = api()
    result = {'schema': 'memveil-live-campaign/1',
              'build': build,
              'mode': mode, 'environment': 'ordinary-linux', 'kernel': 'test-kernel',
              'btf_sha256': 'ab' * 32, 'config_sha256': 'cd' * 32,
              'helpers': {}, 'legs': legs, 'comparisons': comparisons,
              'cleanup': {'before': {}, 'after': {}}}
    if extra:
        result.update(extra)
    result['totals'] = m.campaign_totals(result)
    with (export / 'campaign.json').open('x') as stream:
        json.dump(result, stream, sort_keys=True)
    for ordinal in range(len(legs)):
        m.write_observations(export / ('progress-' + str(ordinal) + '.json'),
                             {'schema': result['schema'], 'build': result['build'],
                              'mode': mode, 'legs': legs[:ordinal + 1]})
    return result


def _pool_export(export, build):
    leg, files = _pool_leg()
    _write_export_leg(export, 0, leg, files)
    return _write_campaign(export, build, 'pool', [leg], [],
                           {'pool': {'legs': 1, 'observation': leg}})


def _overhead_product_leg(ordinal, mode, start_ns):
    import json
    session_bytes = json.dumps({'quality': _campaign_quality(), 'stop': {}}).encode()
    events_bytes = ''.join(json.dumps({'kind': 'bounce_attempt', 'ts_ns': str(tick)})
                           + '\n' for tick in range(3)).encode()
    output = {'ready': True, 'refresh_ns': [], 'error': None}
    if mode == 'live-top-1s':
        output['refresh_ns'] = [str(start_ns + tick * 10**9) for tick in range(1, 60)]
    leg = {'ordinal': str(ordinal), 'mode': mode, 'status': 'PASS',
           'bpf_before': {}, 'bpf_after': {}, 'product_exit': 0, 'cleanup_errors': [],
           'output': output,
           'warmup': _campaign_window(start_ns, 10),
           'workload': _campaign_window(start_ns, 60),
           'stop_signal_ns': str(start_ns + 61 * 10**9),
           'capture': _campaign_capture(session_bytes, events_bytes,
                                        {'bounce_attempt': '3'}),
           'retained_capture': _campaign_retained(session_bytes, events_bytes),
           'retained_verification': 'verified-capture'}
    return leg, {'session.json': session_bytes, 'events.ndjson': events_bytes}


def _overhead_off_leg(ordinal, start_ns):
    return {'ordinal': str(ordinal), 'mode': 'off', 'status': 'PASS',
            'bpf_before': {}, 'bpf_after': {}, 'product_exit': None, 'cleanup_errors': [],
            'warmup': _campaign_window(start_ns, 10),
            'workload': _campaign_window(start_ns, 60),
            'capture': None, 'retained_capture': {},
            'retained_verification': 'verified-capture'}, {}


def _overhead_export(export, build):
    m = api()
    skipped = {'journal-summary', 'journal-callers-detail'}
    legs, files = [], []
    ordinal = 0
    for mode, pair in m.schedule():
        if mode in skipped:
            continue
        order = ('off', mode) if pair % 2 == 0 else (mode, 'off')
        for label in order:
            start_ns = ordinal * 100 * 10**9
            if label == 'off':
                leg, leg_files = _overhead_off_leg(ordinal, start_ns)
            else:
                leg, leg_files = _overhead_product_leg(ordinal, label, start_ns)
            legs.append(leg)
            files.append(leg_files)
            ordinal += 1
    pairs = {mode: ([], []) for mode in m.MODES if mode not in skipped}
    index = 0
    for mode, pair in m.schedule():
        if mode in skipped:
            continue
        first, second = legs[index], legs[index + 1]
        index += 2
        observations = {first['mode']: first, second['mode']: second}
        pairs[mode][0].append(observations['off'])
        pairs[mode][1].append(observations[mode])
    comparisons = []
    for mode, (baselines, observers) in pairs.items():
        for metric in ('block', 'network'):
            measurement = m.compare(
                mode + '/' + metric,
                [row['workload']['metrics'][metric] for row in baselines],
                [row['workload']['metrics'][metric] for row in observers])
            status, reason = m.assess(measurement)
            comparisons.append({'mode': mode, 'metric': metric, 'status': status,
                                'reason': reason, 'measurement': measurement,
                                'target_required': True})
    for mode in sorted(skipped):
        for metric in ('block', 'network'):
            comparisons.append({'mode': mode, 'metric': metric, 'status': 'SKIP',
                                'reason': 'conversion-journal not admitted (test)',
                                'target_required': True})
    for number, (leg, leg_files) in enumerate(zip(legs, files)):
        _write_export_leg(export, number, leg, leg_files)
    return _write_campaign(export, build, 'overhead', legs, comparisons)


def _soak_export(export, build, mixed_legs=30):
    # Honest soak schedule: mixed attempt legs, then one pool
    # leg last. The pool leg reuses the honest pool-leg
    # fixture verbatim (window 0..4261s); mixed windows start
    # past it at 100s spacing, so no two workload windows
    # overlap.
    legs, files = [], []
    for ordinal in range(mixed_legs):
        leg, leg_files = _overhead_product_leg(
            ordinal, 'attempt-record-summary',
            (4262 + ordinal * 100) * 10**9)
        legs.append(leg)
        files.append(leg_files)
    pool_leg, pool_files = _pool_leg()
    pool_leg['ordinal'] = str(mixed_legs)
    legs.append(pool_leg)
    files.append(pool_files)
    for number, (leg, leg_files) in enumerate(zip(legs, files)):
        _write_export_leg(export, number, leg, leg_files)
    measured = float(mixed_legs * 60)
    return _write_campaign(
        export, build, 'soak', legs, [],
        {'mixed_seconds': measured,
         'campaign_seconds_before_pool': measured + 100.0})


def _live_build():
    return {'source_commit': 'a' * 40, 'tree_clean': True,
            'deb_sha256': 'b' * 64}


def _verify(m, export, build, mode):
    """Verify one fixture export through resolved campaign bytes."""
    return m.verify_live_campaign(
        export, mode,
        (export / 'campaign.json').read_bytes(), build)


def test_verify_live_campaign_accepts_honest_pool(tmp_path):
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _pool_export(export, build)
    assert _verify(m, export, build, 'pool') == {
        'legs': '1', 'failed_legs': '0', 'target_failures': '0',
        'cleanup_mismatches': '0'}


def test_verify_live_campaign_refuses_tampered_leg(tmp_path):
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _pool_export(export, build)
    target = export / 'completed-0/capture/events.ndjson'
    target.write_bytes(b'x' + target.read_bytes()[1:])
    with pytest.raises(ValueError, match='changed'):
        _verify(m, export, build, 'pool')


def test_verify_live_campaign_refuses_missing_leg(tmp_path):
    import shutil
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _pool_export(export, build)
    shutil.rmtree(export / 'completed-0')
    with pytest.raises(ValueError, match='inventory'):
        _verify(m, export, build, 'pool')


def test_verify_live_campaign_refuses_predicate_mismatch(tmp_path):
    import hashlib
    import json
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _pool_export(export, build)
    session_path = export / 'completed-0/capture/session.json'
    session = json.loads(session_path.read_bytes())
    session['quality']['detail']['loss_count'] = '5'
    fresh = json.dumps(session, sort_keys=True).encode()
    session_path.write_bytes(fresh)
    digest = hashlib.sha256(fresh).hexdigest()
    for path, nested in ((export / 'campaign.json', True),
                         (export / 'completed-0/observations.json', False)):
        doc = json.loads(path.read_bytes())
        leg = doc['legs'][0] if nested else doc
        leg['capture']['quality']['detail']['loss_count'] = '5'
        leg['capture']['session_sha256'] = digest
        leg['retained_capture']['session.json']['sha256'] = digest
        leg['retained_capture']['session.json']['bytes'] = str(len(fresh))
        if nested:
            path.write_bytes(json.dumps(doc, sort_keys=True).encode())
        else:
            path.write_bytes((json.dumps(doc, sort_keys=True) + '\n').encode())
    with pytest.raises(ValueError, match='loss'):
        _verify(m, export, build, 'pool')


def test_verify_live_campaign_accepts_honest_overhead(tmp_path):
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _overhead_export(export, build)
    assert _verify(m, export, build, 'overhead') == {
        'legs': '20', 'failed_legs': '0', 'target_failures': '0',
        'cleanup_mismatches': '0'}


def test_verify_live_campaign_refuses_workload_tamper(tmp_path):
    import json
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _overhead_export(export, build)
    for path, nested in ((export / 'campaign.json', True),
                         (export / 'completed-1/observations.json', False)):
        doc = json.loads(path.read_bytes())
        leg = doc['legs'][1] if nested else doc
        assert leg['mode'] == 'attempt-record-summary'
        leg['workload']['metrics']['block']['throughput'] = 50.0
        if nested:
            path.write_bytes(json.dumps(doc, sort_keys=True).encode())
        else:
            path.write_bytes((json.dumps(doc, sort_keys=True) + '\n').encode())
    # A bare cached-value tamper refuses at re-derivation,
    # before the comparison replay runs.
    with pytest.raises(ValueError, match='retained operations'):
        _verify(m, export, build, 'overhead')
    # A derivation-consistent tamper (latencies and cache
    # moved together) still refuses at the comparison
    # replay: the re-derived verdict differs from the
    # claimed measurement.
    export = tmp_path / 'consistent'
    export.mkdir()
    _overhead_export(export, build)
    for path, nested in ((export / 'campaign.json', True),
                         (export / 'completed-1/observations.json', False)):
        doc = json.loads(path.read_bytes())
        leg = doc['legs'][1] if nested else doc
        metric = leg['workload']['metrics']['block']
        metric['operation_seconds'] = [50.0]
        metric['p99'] = 50.0
        if nested:
            path.write_bytes(json.dumps(doc, sort_keys=True).encode())
        else:
            path.write_bytes((json.dumps(doc, sort_keys=True) + '\n').encode())
    with pytest.raises(ValueError, match='retained workloads'):
        _verify(m, export, build, 'overhead')


def test_verify_live_campaign_refuses_lying_comparison(tmp_path):
    import json
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _overhead_export(export, build)
    # Lie only in the recorded comparison outcome: the legs
    # (and every cached value) stay honest, so the refusal
    # must come from the re-derived comparison replay, not
    # from an upstream gate.
    campaign_path = export / 'campaign.json'
    doc = json.loads(campaign_path.read_bytes())
    row = next(item for item in doc['comparisons']
               if item['status'] != 'SKIP')
    assert row['status'] == 'PASS'
    row['measurement']['fields']['throughput']['median'] *= 2.0
    doc['totals'] = m.campaign_totals(doc)
    campaign_path.write_bytes(
        json.dumps(doc, sort_keys=True).encode())
    # The lie is well-formed upstream: the target gate still
    # passes and the totals still match the retained legs.
    assert doc['totals'] == {'legs': '20', 'failed_legs': '0',
                             'target_failures': '0',
                             'cleanup_mismatches': '0'}
    m.require_campaign_targets(doc['comparisons'])
    with pytest.raises(ValueError, match='retained workloads'):
        _verify(m, export, build, 'overhead')


def test_verify_live_campaign_refuses_nonzero_leg(tmp_path):
    import json
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _pool_export(export, build)
    for path, nested in ((export / 'campaign.json', True),
                         (export / 'completed-0/observations.json', False)):
        doc = json.loads(path.read_bytes())
        leg = doc['legs'][0] if nested else doc
        leg['product_exit'] = 1
        if nested:
            doc['pool']['observation']['product_exit'] = 1
            path.write_bytes(json.dumps(doc, sort_keys=True).encode())
        else:
            path.write_bytes((json.dumps(doc, sort_keys=True) + '\n').encode())
    with pytest.raises(ValueError, match='exit differs'):
        _verify(m, export, build, 'pool')


def test_verify_live_campaign_refuses_tampered_cached_metric(
        tmp_path):
    import json
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _overhead_export(export, build)
    # Scale every cached throughput together: the pairwise
    # ratios (and the claimed measurements) are unchanged,
    # so a cached-value compare would still accept while the
    # retained operation bytes disagree with every cache.
    campaign_path = export / 'campaign.json'
    doc = json.loads(campaign_path.read_bytes())
    for ordinal, leg in enumerate(doc['legs']):
        for section in ('warmup', 'workload'):
            for metric in leg[section]['metrics'].values():
                metric['throughput'] /= 2.0
        obs_path = export / ('completed-%d/observations.json'
                             % ordinal)
        obs = json.loads(obs_path.read_bytes())
        for section in ('warmup', 'workload'):
            for metric in obs[section]['metrics'].values():
                metric['throughput'] /= 2.0
        obs_path.write_bytes(
            (json.dumps(obs, sort_keys=True) + '\n').encode())
    campaign_path.write_bytes(
        json.dumps(doc, sort_keys=True).encode())
    with pytest.raises(ValueError, match='retained operations'):
        _verify(m, export, build, 'overhead')


def test_verify_live_campaign_refuses_overlapping_soak_windows(
        tmp_path):
    import json
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _soak_export(export, build, mixed_legs=30)
    # Slide leg 1's workload window back over leg 0,
    # keeping its duration (and every derived metric)
    # intact: overlap alone must refuse.
    for path, nested in ((export / 'campaign.json', True),
                         (export / 'completed-1/observations.json', False)):
        doc = json.loads(path.read_bytes())
        leg = doc['legs'][1] if nested else doc
        window = leg['workload']['window']
        window['start_ns'] = str(int(window['start_ns'])
                                 - 50 * 10**9)
        window['end_ns'] = str(int(window['end_ns'])
                               - 50 * 10**9)
        if nested:
            path.write_bytes(json.dumps(doc, sort_keys=True).encode())
        else:
            path.write_bytes((json.dumps(doc, sort_keys=True) + '\n').encode())
    with pytest.raises(ValueError, match='windows overlap'):
        _verify(m, export, build, 'soak')


def test_verify_live_campaign_refuses_mode_mismatch(tmp_path):
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _pool_export(export, build)
    with pytest.raises(ValueError, match='differs from requested'):
        _verify(m, export, build, 'soak')
    with pytest.raises(ValueError, match='requested'):
        _verify(m, export, build, 'nope')
    other = tmp_path / 'other'
    other.mkdir()
    _overhead_export(other, build)
    with pytest.raises(ValueError, match='differs from requested'):
        _verify(m, other, build, 'pool')
    assert _verify(
        m, other, build, 'overhead')['legs'] == '20'


def test_verify_live_campaign_accepts_honest_soak(tmp_path):
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _soak_export(export, build)
    assert _verify(m, export, build, 'soak') == {
        'legs': '31', 'failed_legs': '0', 'target_failures': '0',
        'cleanup_mismatches': '0'}


def test_verify_live_campaign_excludes_off_legs_from_soak_time(
        tmp_path):
    import json
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _soak_export(export, build, mixed_legs=30)
    doc = json.loads((export / 'campaign.json').read_bytes())
    assert doc['mixed_seconds'] == 1800.0
    # Slip an off leg before the pool leg, keeping ordinals
    # and files consistent; its window must not count. Its
    # window sits past the last mixed leg, overlapping none.
    off, _ = _overhead_off_leg(30, (4262 + 30 * 100) * 10**9)
    legs = doc['legs']
    legs.insert(-1, off)
    for ordinal, leg in enumerate(legs):
        leg['ordinal'] = str(ordinal)
    doc['totals'] = m.campaign_totals(doc)
    shifted = tmp_path / 'shifted'
    shifted.mkdir()
    for ordinal, leg in enumerate(legs):
        files = {}
        if leg.get('mode') != 'off':
            source = export / ('completed-%d/capture' % ordinal
                               if ordinal < 30 else 'completed-30/capture')
            files = {name: (source / name).read_bytes()
                     for name in os.listdir(source)}
        _write_export_leg(shifted, ordinal, leg, files)
    _write_campaign(shifted, build, 'soak', legs, [],
                    {'mixed_seconds': 1800.0,
                     'campaign_seconds_before_pool': 1900.0})
    assert _verify(
        m, shifted, build, 'soak')['legs'] == '32'
    # The same export claiming the off window counted
    # refuses: mixed time excludes off legs.
    tampered = json.loads(
        (shifted / 'campaign.json').read_bytes())
    tampered['mixed_seconds'] = 1860.0
    (shifted / 'campaign.json').write_text(
        json.dumps(tampered, sort_keys=True))
    with pytest.raises(ValueError, match='soak measurement'):
        _verify(m, shifted, build, 'soak')


def test_verify_live_campaign_refuses_soak_schedule_drift(
        tmp_path):
    import json
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _soak_export(export, build, mixed_legs=30)
    for path, nested in ((export / 'campaign.json', True),
                         (export / 'completed-0/observations.json', False)):
        doc = json.loads(path.read_bytes())
        leg = doc['legs'][0] if nested else doc
        assert leg['mode'] == 'attempt-record-summary'
        leg['mode'] = 'journal-summary'
        if nested:
            path.write_bytes(json.dumps(doc, sort_keys=True).encode())
        else:
            path.write_bytes((json.dumps(doc, sort_keys=True) + '\n').encode())
    with pytest.raises(ValueError, match='schedule differs'):
        _verify(m, export, build, 'soak')


def _export_argv_export(cmd):
    for token in cmd:
        if token.startswith('--rwdir=/tmp/export='):
            return Path(token[len('--rwdir=/tmp/export='):])
    raise AssertionError('guest argv lacks the export mount')


def test_host_acceptance_reverifies_export(monkeypatch, tmp_path):
    import json
    from types import SimpleNamespace
    m, build, _ = _dev_host_env(monkeypatch, tmp_path,
                                armed='MEMVEIL_VM_LIVE_SOAK')
    honest = tmp_path / 'honest'
    honest.mkdir()
    _pool_export(honest, build)
    def fake_guest(cmd, timeout):
        import shutil
        export = _export_argv_export(cmd)
        shutil.copytree(honest, export, dirs_exist_ok=True)
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    monkeypatch.setitem(sys.modules, 'vm_process',
                        SimpleNamespace(run_owned_guest=fake_guest))
    receipt = m.host('pool', deb='dev.deb',
                     opts={'out': str(tmp_path)})
    assert receipt['mode'] == 'pool' and receipt['build'] == build
    exit_doc = json.loads((Path(receipt['evidence']) / 'exit.json').read_text())
    assert exit_doc['totals'] == {'legs': '1', 'failed_legs': '0',
                                  'target_failures': '0', 'cleanup_mismatches': '0'}
    assert exit_doc['build'] == build


def test_host_acceptance_refuses_tampered_export(monkeypatch, tmp_path):
    import shutil
    from types import SimpleNamespace
    m, build, _ = _dev_host_env(monkeypatch, tmp_path,
                                armed='MEMVEIL_VM_LIVE_SOAK')
    tampered = tmp_path / 'tampered'
    tampered.mkdir()
    _pool_export(tampered, build)
    shutil.rmtree(tampered / 'completed-0')
    def fake_guest(cmd, timeout):
        export = _export_argv_export(cmd)
        shutil.copytree(tampered, export, dirs_exist_ok=True)
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    monkeypatch.setitem(sys.modules, 'vm_process',
                        SimpleNamespace(run_owned_guest=fake_guest))
    with pytest.raises(ValueError, match='inventory'):
        m.host('pool', deb='dev.deb', opts={'out': str(tmp_path)})


def test_campaign_build_records_clean_commit_and_deb(tmp_path, monkeypatch):
    import hashlib
    m = api()
    deb = tmp_path / 'dev.deb'
    deb.write_bytes(b'development bytes')
    seen = []
    def fake_launch(repo):
        seen.append(repo)
        return {'source_commit': 'a' * 40, 'tree_clean': True}
    monkeypatch.setattr(m, 'launch_build', fake_launch)
    build = m.campaign_build(str(deb))
    assert seen == [str(m.ROOT)]
    assert build['source_commit'] == 'a' * 40
    assert build['tree_clean'] is True
    assert build['deb_sha256'] == hashlib.sha256(b'development bytes').hexdigest()


def test_campaign_build_refuses_without_deb(tmp_path, monkeypatch):
    m = api()
    with pytest.raises(ValueError, match='need --deb/MV_DEB'):
        m.campaign_build(None)
    with pytest.raises(ValueError, match='need --deb/MV_DEB'):
        m.campaign_build(str(tmp_path / 'absent.deb'))
    deb = tmp_path / 'env.deb'
    deb.write_bytes(b'development bytes')
    monkeypatch.setenv('MV_DEB', str(deb))
    seen = []
    monkeypatch.setattr(m, 'campaign_build', lambda arg: seen.append(arg) or _live_build())
    monkeypatch.setenv('MEMVEIL_VM_PERF', '1')
    monkeypatch.setattr(m, 'ROOT', tmp_path)
    from types import SimpleNamespace
    monkeypatch.setitem(sys.modules, 'test_attempt_capture',
                        SimpleNamespace(gate_prefix=lambda: (['true'], None)))
    monkeypatch.setitem(sys.modules, 'vm_process',
                        SimpleNamespace(run_owned_guest=lambda *a, **k: (_ for _ in ()).throw(
                            ValueError('reached boot'))))
    with pytest.raises(ValueError, match='reached boot'):
        m.host('overhead')
    assert seen == [str(deb)]


def test_verify_live_campaign_refuses_build_mismatch(tmp_path):
    import json
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _pool_export(export, build)
    other = dict(build, deb_sha256='c' * 64)
    with pytest.raises(ValueError, match='launched build'):
        _verify(m, export, other, 'pool')


def test_verify_live_campaign_refuses_malformed_build(tmp_path):
    import json
    m = api()
    build = _live_build()
    export = tmp_path / 'export'
    export.mkdir()
    _pool_export(export, build)
    path = export / 'campaign.json'
    doc = json.loads(path.read_bytes())
    doc['build'] = dict(build, source_commit='zz')
    path.write_bytes(json.dumps(doc, sort_keys=True).encode())
    with pytest.raises(ValueError, match='build commit'):
        _verify(m, export, build, 'pool')
    doc['build'] = dict(build, tree_clean='yes')
    path.write_bytes(json.dumps(doc, sort_keys=True).encode())
    with pytest.raises(ValueError, match='cleanliness'):
        _verify(m, export, build, 'pool')


def test_guest_refuses_without_owned_identity():
    import json
    m = api()
    build = json.dumps(_live_build(), sort_keys=True)
    with pytest.raises(ValueError, match='owned isolated guest'):
        m.guest('pool', '/unused.deb', '0123456789abcdef',
                '/tmp/export', 'host-boot-id',
                '/tmp/memveil-local-evidence', build)


def _hermetic_repo(tmp_path, tag, dirty=False):
    """Fresh git checkout; dirty adds an uncommitted edit."""
    import subprocess
    root = tmp_path / tag
    root.mkdir()
    home = tmp_path / ("home-" + tag)
    home.mkdir()
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1",
               HOME=str(home))

    def git(*args):
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True, timeout=30, env=env)
        assert proc.returncode == 0, (args, proc.stderr[-200:])
        return proc.stdout.decode().strip()

    git("init", "-q")
    git("-c", "user.email=t@t", "-c", "user.name=t",
        "commit", "-q", "--allow-empty", "-m", "base")
    if dirty:
        (root / "edit.txt").write_text("uncommitted\n")
    return str(root)


def test_launch_build_clean_tree_hermetic(tmp_path):
    """Clean-tree gate: record on clean, refuse dirty or absent.

    Hermetic tmp checkouts (depth-1 safe): this is the
    CI-executed proof for the shared gate every armed
    runner refuses through.
    """
    import subprocess
    m = api()
    clean = _hermetic_repo(tmp_path, "clean-tree")
    head = subprocess.run(
        ["git", "-C", clean, "rev-parse", "HEAD"],
        capture_output=True, timeout=30).stdout.decode().strip()
    assert m.launch_build(clean) == {"source_commit": head,
                                     "tree_clean": True}
    dirty = _hermetic_repo(tmp_path, "dirty-tree", dirty=True)
    with pytest.raises(ValueError, match="dirty tree"):
        m.launch_build(dirty)
    with pytest.raises(ValueError):
        m.launch_build(str(tmp_path / "no-repo"))
