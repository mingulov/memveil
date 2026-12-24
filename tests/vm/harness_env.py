# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared exact VM and oracle tool identities; no installation or boot."""
import json
import os
import subprocess
from pathlib import Path


def check_harness_versions(vng):
    here = Path(__file__).parent
    lock = json.loads((here / 'harness.lock.json').read_text())
    lock.update(json.loads((here / 'kernels.lock.json').read_text())['tools'])
    observed = {}
    commands = (('vng', [vng, '--version']),
                ('qemu', ['qemu-system-x86_64', '--version']),
                ('bpftrace', ['bpftrace', '--version']),
                ('bpftool', ['bpftool', '--version']))
    for name, cmd in commands:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError('VM harness identity unreadable: ' + name) from exc
        line = proc.stdout.splitlines()[0] if proc.stdout else ''
        # QEMU may append its packaging attribution after the exact generation.
        if proc.returncode or not (line == lock[name] or
                name == 'qemu' and line.startswith(lock[name] + ' (')):
            raise ValueError('VM harness identity drift: ' + name + ' ' + repr(line))
        observed[name] = line
    return observed


def check_nobtf_oracle(expected):
    """Resolve the nobtf oracle bpftrace from MV_BPFTRACE_NOBTF.

    Only rows whose lock entry selects the bpftrace_nobtf pin
    need this binary (today just 6.12.114-nobtf: stock 0.24.2
    could not compile any program without BTF; not checked with
    0.26.0). The variable must
    name an absolute executable file whose --version first line
    equals the expected lock pin exactly. Returns the absolute
    path. Raises ValueError otherwise; never falls back to
    PATH, so a missing override refuses the row instead of
    silently running the wrong generation.
    """
    if not isinstance(expected, str) or not expected:
        raise ValueError('nobtf oracle pin is missing')
    raw = os.environ.get('MV_BPFTRACE_NOBTF', '')
    if not raw:
        raise ValueError('nobtf oracle needs MV_BPFTRACE_NOBTF')
    if not os.path.isabs(raw):
        raise ValueError('nobtf oracle path is not absolute')
    if not os.path.isfile(raw) or not os.access(raw, os.X_OK):
        raise ValueError('nobtf oracle is not executable: ' + raw)
    try:
        proc = subprocess.run([raw, '--version'],
                              capture_output=True, text=True,
                              timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError('nobtf oracle version unreadable') from exc
    line = proc.stdout.splitlines()[0] if proc.stdout else ''
    if proc.returncode or line != expected:
        raise ValueError('nobtf oracle drift: ' + repr(line))
    return raw
