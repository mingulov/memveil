# SPDX-License-Identifier: GPL-3.0-or-later
"""action.yml and its script, with a program and servers that are made up;
and the LISA tool, which is the one of the page."""
import ast
import hashlib
import re
import subprocess

import pytest
import yaml

from support.program import ROOT

SCRIPT = ROOT / 'scripts/action.sh'
NAME = 'memveil-0.7.0-linux-x86_64-musl'
PROGRAM = '#!/bin/bash\nprintf "%s\\0" "$@" >"$LOG.program"\nexit "$ENDS"\n'
CURL = '''#!/bin/bash
echo "${@: -1}" >>"$LOG.curl"
[ "$FETCHED" = 0 ] || exit "$FETCHED"
cp "$FILES/$(basename "${@: -1}")" "${@: -2:1}"
'''
GH = '#!/bin/bash\nprintf "%s\\n" "$@" >"$LOG.gh"\nexit "$ATTESTED"\n'
SUDO = '#!/bin/bash\nexec "$@"\n'


def path_of(tmp_path):
    return '%s:/usr/bin:/bin' % (tmp_path / 'bin')


def act(tmp_path, *, sha=None, attested=0, ends=0, curl=0, **inputs):
    files, tools = tmp_path / 'files', tmp_path / 'bin'
    files.mkdir()
    tools.mkdir()
    (files / NAME).write_text(PROGRAM)
    sha = sha or hashlib.sha256(PROGRAM.encode()).hexdigest()
    (files / 'SHA256SUMS').write_text(
        '%s  %s\n%s  other.deb\n' % (sha, NAME, '0' * 64))
    (files / 'memveil.attestation.json').write_text('{}')
    for name, text in (('curl', CURL), ('gh', GH), ('sudo', SUDO)):
        (tools / name).write_text(text)
        (tools / name).chmod(0o755)
    inputs = {'VERSION': '0.7.0', 'COMMAND': 'true', 'LIMITS': '',
              'OUTPUT': 'memveil-recording', **inputs}
    done = subprocess.run([SCRIPT], cwd=tmp_path, capture_output=True,
                          text=True, env={
        'PATH': path_of(tmp_path), 'LOG': str(tmp_path / 'log'),
        'FILES': str(files), 'ATTESTED': str(attested), 'ENDS': str(ends),
        'FETCHED': str(curl),
        'RUNNER_TEMP': str(tmp_path),
        'GITHUB_OUTPUT': str(tmp_path / 'outputs'), **inputs})
    log = tmp_path / 'log.program'
    words = log.read_text().split('\0')[:-1] if log.exists() else None
    return done, words


def test_the_words_reach_the_program_whole(tmp_path):
    command = 'echo "$(id)" \'a  b\'; `x` *\n# two lines'
    done, words = act(tmp_path, COMMAND=command, VERSION='v0.7.0', ends=5,
                      LIMITS='--strict\n  --fail-if-grown 8M --fail-if-plain /*',
                      OUTPUT='a "b" $(x)/')
    assert done.returncode == 5, done.stderr
    out = 'a "b" $(x)'
    assert words == ['shared', '--output', out, '--junit', out + '.xml',
                     '--strict', '--fail-if-grown', '8M', '--fail-if-plain',
                     '/*', '--', 'env', 'PATH=' + path_of(tmp_path),
                     'bash', '-eo', 'pipefail', '-c', command]
    assert (tmp_path / 'outputs').read_text() == (
        'recording=%s\njunit=%s.xml\nexit-code=5\n' % (out, out))
    urls = (tmp_path / 'log.curl').read_text().splitlines()
    base = 'https://github.com/mingulov/memveil/releases/download/v0.7.0/'
    assert urls == [base + name for name in (
        NAME, 'SHA256SUMS', 'memveil.attestation.json')]
    asked = (tmp_path / 'log.gh').read_text().splitlines()
    assert asked[:2] == ['attestation', 'verify']
    assert asked[asked.index('--source-ref') + 1] == 'refs/tags/v0.7.0'
    assert asked[asked.index('--repo') + 1] == 'mingulov/memveil'


def test_no_limits_are_no_words(tmp_path):
    done, words = act(tmp_path)
    assert (done.returncode, words[5:7]) == (0, ['--', 'env'])
    assert words[8:] == ['bash', '-eo', 'pipefail', '-c', 'true']


# 4 and 5 are answers of the program: no other tool gives them here.
@pytest.mark.parametrize('wrong', [
    {'sha': '1' * 64}, {'attested': 1}, {'attested': 4}, {'curl': 5}])
def test_a_download_that_fails_a_check_is_not_started(tmp_path, wrong):
    done, words = act(tmp_path, **wrong)
    assert (done.returncode, words) == (1, None), done.stderr
    assert 'memveil action: ' in done.stderr


@pytest.mark.parametrize('wrong', [
    {'VERSION': ''}, {'VERSION': '0.7.0/../x'}, {'VERSION': 'latest'},
    {'VERSION': '0.6.1'}, {'VERSION': '0.7.0\nx'}, {'COMMAND': ''},
    {'OUTPUT': ''}, {'OUTPUT': '/'}, {'OUTPUT': '//'},
    {'OUTPUT': '-x'}, {'OUTPUT': 'a\nb=c'},
    {'LIMITS': '--strict -- rm'}, {'LIMITS': '--from x'},
    {'LIMITS': '--output=x'},
])
def test_a_wrong_input_downloads_nothing(tmp_path, wrong):
    done, words = act(tmp_path, **wrong)
    assert done.returncode == 2, done.stderr
    assert 'memveil action: ' in done.stderr
    assert words is None and not (tmp_path / 'log.curl').exists()


def test_no_input_is_written_into_a_shell_line():
    action = yaml.safe_load((ROOT / 'action.yml').read_text())
    steps = action['runs']['steps']
    assert [step['run'] for step in steps] == [
        '"$GITHUB_ACTION_PATH/scripts/action.sh"']
    given = steps[0]['env']
    assert set(action['inputs']) == {'version', 'command', 'limits', 'output'}
    for name in action['inputs']:
        assert given[name.upper()] == '${{ inputs.%s }}' % name
    page = (ROOT / 'docs/for-tools.md').read_text()
    part = page.split('## In GitHub Actions')[1].split('\n## ')[0]
    assert re.findall(r'^\| `([a-z-]+)` \|', part, re.M) == list(
        action['inputs'])
    for name in action['outputs']:
        assert '`%s`' % name in part


def test_the_lisa_tool_is_that_of_the_page():
    page = (ROOT / 'docs/for-tools.md').read_text()
    block = next(text for text in re.findall(r'```python\n(.*?)```', page, re.S)
                 if 'class MemVeil(Tool)' in text)
    module = (ROOT / 'contrib/lisa/memveil.py').read_text()
    ast.parse(module)
    assert module.endswith('\n\n' + block)
