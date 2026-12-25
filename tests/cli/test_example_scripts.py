# SPDX-License-Identifier: GPL-3.0-or-later
"""The scripts under examples/ordinary-observations run with the real program."""
import copy
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support.program import PROGRAM, ROOT

SCRIPTS = ROOT / 'examples/ordinary-observations'


def start(*args, **env):
    return subprocess.run([str(arg) for arg in args], env={**os.environ, **env},
                          stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=300)


def test_two_windows_and_a_write_in_the_second(tmp_path):
    out = tmp_path / 'new'
    env = {'MEMVEIL': PROGRAM, 'DURATION_SECONDS': '4'}
    done = start('bash', SCRIPTS / 'run.sh', out, **env)
    assert done.returncode == 0, done.stderr
    receipt = json.loads((out / 'workload-window.json').read_text())
    assert receipt['status'] == 'contained'
    assert not (out / 'workload.tmp').exists()
    for window in 'idle', 'io':
        report = json.loads((out / f'{window}.report.json').read_text())
        assert report['integrity']['status'] == 'verified'
        assert (out / f'{window}.report.txt').stat().st_size > 0
    # A second run does not write over the first.
    again = start('bash', SCRIPTS / 'run.sh', out, **env)
    assert again.returncode == 2 and 'Refusing to overwrite' in again.stderr
    window_refusals(out)


def window_refusals(out):
    """check-window.py refuses other times and another or a changed recording."""
    session = json.loads((out / 'io/session.json').read_text())
    report = json.loads((out / 'io.report.json').read_text())
    begin, end = (int(session['capture']['window'][key])
                  for key in ('start_ns', 'end_ns'))

    def verdict(before, after, session=session, report=report):
        (out / 'io/session.json').write_text(json.dumps(session))
        (out / 'io.report.json').write_text(json.dumps(report))
        done = start(sys.executable, SCRIPTS / 'check-window.py', out,
                     before, after, 4)
        said = json.loads(done.stdout)
        assert (done.returncode == 0) == (said['status'] == 'contained')
        return said.get('reason')

    limit = begin + 4 * 10**9
    assert limit < end
    assert verdict(begin, limit - 1) is None
    assert verdict(begin, limit) == 'outside-requested-window'
    assert verdict(begin - 1, limit - 1) == 'outside-capture-window'
    assert verdict(begin, end) == 'outside-capture-window'
    stopped = copy.deepcopy(session)
    stopped['capture']['end_reason'] = 'signal'
    assert verdict(begin, limit - 1, stopped) == 'unexpected-end-reason'
    unsealed = copy.deepcopy(report)
    unsealed['integrity']['status'] = 'checkpoint_prefix'
    for changed in unsealed, {**report, 'session_id': 'another'}:
        assert verdict(begin, limit - 1, report=changed) == (
            'unverified-active-window')


def test_a_refused_recording_leaves_no_window(tmp_path):
    out = tmp_path / 'new'
    refuses = tmp_path / 'memveil'
    refuses.write_text('#!/bin/sh\necho "$1" >> "$0.asked"\nexit 3\n')
    refuses.chmod(0o755)
    done = start('bash', SCRIPTS / 'run.sh', out, MEMVEIL=refuses)
    assert (tmp_path / 'memveil.asked').read_text() == 'doctor\n'
    assert done.returncode == 3 and 'Doctor refused' in done.stderr
    assert not (out / 'idle').exists()
    assert not (out / 'workload-window.json').exists()


def test_two_owner_states_around_one_snapshot(tmp_path):
    done = start(sys.executable, SCRIPTS / 'snapshot-control.py',
                 '--memveil', PROGRAM, tmp_path)
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)
    marks = [row['marks'] for row in result['external_owner_control']['phases']]
    assert marks == [[True, True], [True, True], [False, True], [False, True],
                     [False, False]]
    low, high = result['native_snapshot']['sweep_from_attach_ns']
    assert 0 <= low <= high < result['native_snapshot']['recorded_window_ns']
    assert not list(tmp_path.iterdir())


def test_a_snapshot_that_does_not_fit_is_refused(tmp_path):
    """One real recording is right; each change of what belongs to it is not."""
    script = runpy.run_path(str(SCRIPTS / 'snapshot-control.py'))
    confirm, seen = script['confirm'], []
    script['run'].__globals__['confirm'] = lambda *args: seen.extend(args)
    script['run'](Path(PROGRAM), tmp_path, 3)
    confirm(*seen)

    def refused(change):
        args = copy.deepcopy(seen)
        change(*args)
        try:
            confirm(*args)
        except ValueError:
            return True
        return False

    def sweep(session):
        return next(row for row in session['exposure']['baseline_samples']
                    if row['sample_id'] == 'mapping-sweep-count')

    def shown(report):
        return next(row for row in report['observations']['samples']
                    if row['source_id'] == script['SOURCE'])

    changes = {
        'unsealed': lambda s, r, *_: r['integrity'].update(status='checkpoint_prefix'),
        'stopped': lambda s, r, *_: s['capture'].update(end_reason='signal'),
        'another run': lambda s, r, *_: r.update(session_id='another'),
        'two samples': lambda s, r, *_: s['exposure'][
            'baseline_samples'].append(dict(sweep(s))),
        'another count': lambda s, r, *_: shown(r)['counts'].update(
            {next(k for k in shown(r)['counts']
                  if k.replace('_', '-') in script['COUNTS']): '4242'}),
        'another time': lambda s, r, *_: shown(r).update(
            end_ns=str(int(shown(r)['end_ns']) + 1)),
        'a phase is missing': lambda s, r, ready, phases, *_: phases.pop(0),
        'the mark stayed': lambda s, r, ready, phases, *_: phases.__setitem__(
            2, (*phases[2][:3], (True, True))),
        'closed after the snapshot': lambda s, r, ready, phases, *_:
            phases.__setitem__(2, (*phases[2][:2],
                                   int(shown(r)['start_ns']), phases[2][3]))}
    assert [name for name, change in changes.items() if not refused(change)
            ] == []
