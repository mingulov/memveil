# SPDX-License-Identifier: GPL-3.0-or-later
"""`memveil pack`: one new file that other programs can unpack."""
import json
import resource
import subprocess
import tarfile

import jsonschema

from support.program import PROGRAM, ROOT

RECORDING = ROOT / 'examples/real-capture'


def pack(*args, **more):
    return subprocess.run([PROGRAM, 'pack', *map(str, args)], text=True,
                          stderr=subprocess.PIPE,
                          **{'stdout': subprocess.PIPE, **more})


def test_a_pack_is_read_with_the_tools_of_everybody(tmp_path):
    out = tmp_path / 'a b.tar.gz'
    done = pack(RECORDING, '-o', out)
    assert (done.returncode, done.stderr) == (0, '')
    assert out.stat().st_mode & 0o777 == 0o600
    assert subprocess.run(['gzip', '-t', out]).returncode == 0
    with tarfile.open(out) as tar:
        files = {m.name.removeprefix('memveil-pack/'): m for m in tar}
        assert list(files) == ['recording/session.json',
                               'recording/events.ndjson', 'doctor.json',
                               'CONTENTS.txt']
        text = {}
        for name, member in files.items():
            assert (member.isreg(), member.mode, member.uid, member.gid,
                    member.uname, member.gname) == (True, 0o600, 0, 0, '', '')
            assert member.mtime == int(
                (RECORDING / 'session.json').stat().st_mtime)
            text[name] = tar.extractfile(member).read()
    for name in ('session.json', 'events.ndjson'):
        assert text['recording/' + name] == (RECORDING / name).read_bytes()
    schema = json.loads((ROOT / 'schemas/doctor-v0.7.schema.json').read_text())
    jsonschema.validate(json.loads(text['doctor.json']), schema)
    # The list of the file is the one on the screen, with every other file.
    listed = text['CONTENTS.txt'].decode()
    assert done.stdout == listed + "\nPacked in '%s'\n" % out
    for name, member in files.items():
        size = '' if name == 'CONTENTS.txt' else '  %d bytes' % member.size
        assert 'memveil-pack/%s%s\n    ' % (name, size) in listed
    # And it is a recording again.
    with tarfile.open(out) as tar:
        tar.extractall(tmp_path, filter='data')
    report = subprocess.run(
        [PROGRAM, 'report', tmp_path / 'memveil-pack/recording'],
        capture_output=True)
    assert report.returncode == 0


def test_a_failure_leaves_nothing(tmp_path):
    out = tmp_path / 'x.tar.gz'

    def small():
        resource.setrlimit(resource.RLIMIT_FSIZE, (1000, 1000))

    full = pack(RECORDING, '-o', out, preexec_fn=small)
    assert full.returncode == 1
    assert full.stderr.startswith('memveil pack: cannot write the file of ')
    # Nobody saw the list, so there is no file.
    with open('/dev/full', 'w') as sink:
        assert pack(RECORDING, '-o', out, stdout=sink).returncode == 1
    none = pack(tmp_path, '-o', out)
    assert (none.returncode, none.stdout) == (2, '')
    assert list(tmp_path.iterdir()) == []


def test_what_exists_stays(tmp_path):
    out = tmp_path / 'x.tar.gz'
    out.write_text('mine')
    done = pack(RECORDING, '-o', out)
    assert (done.returncode, done.stdout) == (3, '')
    assert 'memveil pack: code: output-exists\n' in done.stderr
    assert [p.name for p in tmp_path.iterdir()] == ['x.tar.gz']
    assert out.read_text() == 'mine'
