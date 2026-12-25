# SPDX-License-Identifier: GPL-3.0-or-later
"""tools/reproduce: what it builds, and that only the same bytes pass."""
import hashlib
import io
import os
import shutil
import subprocess
import tarfile

import pytest

from support.program import ROOT

PROGRAM = b'\x7fELF made up\n'
# Keeps its words and the files it is given, and "builds" the program.
ENGINE = '''#!/bin/bash
printf '%s\\n' "${0##*/}" "$@" >"$LOG"
cat >"$LOG.tar"
echo 'a line of the compiler' >&2
printf '\\x7fELF made up\\n'
exit "$ENDS"
'''


@pytest.fixture
def checkout(tmp_path):
    """A small repository with the script, and an engine that is made up."""
    root = tmp_path / 'checkout'
    (root / 'tools').mkdir(parents=True)
    shutil.copy2(ROOT / 'tools/reproduce', root / 'tools')
    (root / 'file').write_text('committed')
    git = ['git', '-C', root, '-c', 'user.name=x', '-c', 'user.email=x@y']
    subprocess.run([*git, 'init', '-q'], check=True)
    subprocess.run([*git, 'add', '.'], check=True)
    subprocess.run([*git, 'commit', '-qm', 'x'], check=True)
    (root / 'file').write_text('changed')
    tools = tmp_path / 'bin'
    tools.mkdir()
    for name in ('bash', 'cat', 'chmod', 'cp', 'cut', 'dirname', 'env', 'git',
                 'mktemp', 'rm', 'rmdir', 'sed', 'sha256sum'):
        (tools / name).symlink_to(shutil.which(name))
    return root


def run(checkout, *args, engine='podman', ends=0):
    tools = checkout.parent / 'bin'
    if engine:
        (tools / engine).write_text(ENGINE)
        (tools / engine).chmod(0o755)
    temporary = checkout.parent / 'tmp'
    temporary.mkdir(exist_ok=True)
    done = subprocess.run(
        [checkout / 'tools/reproduce', *args], capture_output=True, text=True,
        env={'PATH': str(tools), 'LOG': str(checkout.parent / 'log'),
             'ENDS': str(ends), 'TMPDIR': str(temporary)})
    assert list(temporary.iterdir()) == []
    return done


@pytest.mark.parametrize('engine', ['podman', 'docker'])
def test_the_same_bytes_pass(checkout, engine):
    program = checkout.parent / 'a program'
    program.write_bytes(PROGRAM)
    out = checkout.parent / 'built here'
    done = run(checkout, '--out', out, program, engine=engine)
    assert done.returncode == 0, done.stderr
    assert done.stdout.endswith('the same program\n')
    assert out.read_bytes() == PROGRAM and os.access(out, os.X_OK)
    sha = hashlib.sha256(PROGRAM).hexdigest()
    assert run(checkout, sha.upper(), engine=engine).returncode == 0
    words = (checkout.parent / 'log').read_text().splitlines()
    assert words[0] == engine
    # The place of the CI runner, and the files as they were committed.
    assert words[-1] == '/home/runner/work/memveil/memveil'
    raw = io.BytesIO((checkout.parent / 'log.tar').read_bytes())
    with tarfile.open(fileobj=raw) as tar:
        assert tar.extractfile('file').read() == b'committed'
    assert 'not committed' in done.stderr


def test_other_bytes_and_a_failed_build_do_not_pass(checkout):
    done = run(checkout, '0' * 64)
    assert done.returncode == 1
    assert 'NOT the same' in done.stderr and 'the same' not in done.stdout
    sha = hashlib.sha256(PROGRAM).hexdigest()
    done = run(checkout, sha, ends=3)
    assert (done.returncode, done.stdout) == (1, '')
    assert 'the build failed' in done.stderr


def test_wrong_words_start_nothing(checkout):
    there = checkout / 'file'
    sha = '0' * 64
    for args in ([], ['none'], ['0' * 63], [sha, sha], ['--out'],
                 ['--out', there, sha]):
        done = run(checkout, *args)
        assert done.returncode == 2, args
        assert done.stderr and not done.stdout
        assert not (checkout.parent / 'log').exists()
    (checkout.parent / 'bin/podman').unlink()
    done = run(checkout, sha, engine='')
    assert done.returncode == 2
    assert 'podman or docker' in done.stderr


def test_the_versions_are_those_of_the_repository():
    text = (ROOT / 'tools/reproduce').read_text()
    for rel in ('rust-toolchain.toml', 'crates/ebpf/rust-toolchain.toml'):
        channel = (ROOT / rel).read_text().split('channel = "')[1]
        assert channel.split('"')[0] not in text
    # What it reads from the source is there in this form.
    line = next(line for line in (ROOT / 'build.rs').read_text().splitlines()
                if line.startswith('const BPF_LINKER_VERSION'))
    assert line.count('"') == 2 and line.endswith('";')
