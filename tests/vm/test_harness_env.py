# SPDX-License-Identifier: GPL-3.0-or-later
"""Every locked runner and oracle version must pass before boot."""
import ast
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import pytest
import harness_env

HERE = Path(__file__).resolve().parent


@pytest.fixture
def commands(tmp_path, monkeypatch):
    expected = json.loads((HERE / 'harness.lock.json').read_text())
    expected = {k: expected[k] for k in ('vng', 'qemu')}
    tools = json.loads((HERE / 'kernels.lock.json').read_text())['tools']
    expected.update({k: tools[k] for k in ('bpftrace', 'bpftool')})
    names = {'vng': 'vng', 'qemu': 'qemu-system-x86_64',
             'bpftrace': 'bpftrace', 'bpftool': 'bpftool'}
    paths = {}
    for name, version in expected.items():
        p = tmp_path / names[name]
        p.write_text('#!/bin/sh\nprintf "%s\\n" "' + version + '"\n')
        p.chmod(0o755)
        paths[name] = p
    monkeypatch.setenv('PATH', str(tmp_path) + os.pathsep + os.environ['PATH'])
    return paths, expected


def test_preboot_checks_all_four_locks(commands):
    paths, expected = commands
    assert harness_env.check_harness_versions(str(paths['vng'])) == expected


@pytest.mark.parametrize('name', ['vng', 'qemu', 'bpftrace', 'bpftool'])
def test_any_tool_drift_refuses_preboot(commands, name):
    paths, _ = commands
    paths[name].write_text('#!/bin/sh\nprintf "unlocked generation\\n"\n')
    with pytest.raises(ValueError, match='identity drift: ' + name):
        harness_env.check_harness_versions(str(paths['vng']))


def test_qemu_packaging_suffix_preserves_exact_generation(commands):
    paths, expected = commands
    line = expected['qemu'] + ' (packager build)'
    paths['qemu'].write_text('#!/bin/sh\nprintf "%s\\n" "' + line + '"\n')
    assert harness_env.check_harness_versions(str(paths['vng']))['qemu'] == line


def test_sudo_keeps_preflight_tool_selection_with_separate_vng_prefix(
        commands, tmp_path, monkeypatch):
    import shutil
    import subprocess
    import test_attempt_capture as gate
    paths, expected = commands
    vng_dir = tmp_path / 'vng-only'
    vng_dir.mkdir()
    vng = vng_dir / 'vng'
    vng.write_bytes(paths['vng'].read_bytes())
    vng.chmod(0o755)
    # A vng installation must neither hide the caller's isolated tools nor
    # shadow them with unrelated executables beside vng.
    for name in ('qemu', 'bpftrace', 'bpftool'):
        shadow = vng_dir / paths[name].name
        shadow.write_text('#!/bin/sh\nprintf "unlocked generation\\n"\n')
        shadow.chmod(0o755)
    monkeypatch.setenv('VNG', str(vng))
    real_exists, real_access, real_run = os.path.exists, os.access, subprocess.run
    monkeypatch.setattr(os.path, 'exists', lambda p:
                        True if p == '/dev/kvm' else real_exists(p))
    monkeypatch.setattr(os, 'access', lambda p, mode:
                        False if str(p).startswith(('/boot/', '/dev/kvm'))
                        else real_access(p, mode))

    def allow_sudo_probe(args, **kwargs):
        if args == ['sudo', '-n', 'true']:
            return subprocess.CompletedProcess(args, 0, b'', b'')
        return real_run(args, **kwargs)

    monkeypatch.setattr(subprocess, 'run', allow_sudo_probe)
    prefix, env = gate.gate_prefix()
    assert prefix[:3] == ['sudo', '-n', 'env']
    assert prefix[3] == 'PATH=' + env['PATH']
    assert prefix[-1] == str(vng)
    for name in ('qemu', 'bpftrace', 'bpftool'):
        selected = shutil.which(paths[name].name, path=env['PATH'])
        assert selected == str(paths[name])
        proc = real_run([selected, '--version'], env=env,
                        capture_output=True, text=True)
        assert proc.returncode == 0
        assert proc.stdout.splitlines()[0] == expected[name]


def _nobtf_pin():
    tools = json.loads((HERE / 'kernels.lock.json').read_text())['tools']
    return tools['bpftrace_nobtf']


def _version_script(path, line):
    path.write_text('#!/bin/sh\nprintf "%s\\n" "' + line + '"\n')
    path.chmod(0o755)


def test_nobtf_oracle_resolves_exact_pin(tmp_path, monkeypatch):
    binary = tmp_path / 'bpftrace-0.25'
    _version_script(binary, _nobtf_pin())
    monkeypatch.setenv('MV_BPFTRACE_NOBTF', str(binary))
    assert harness_env.check_nobtf_oracle(_nobtf_pin()) == str(binary)


def test_nobtf_oracle_unset_refuses(monkeypatch):
    monkeypatch.delenv('MV_BPFTRACE_NOBTF', raising=False)
    with pytest.raises(ValueError, match='needs MV_BPFTRACE_NOBTF'):
        harness_env.check_nobtf_oracle(_nobtf_pin())


def test_nobtf_oracle_relative_path_refuses(tmp_path, monkeypatch):
    monkeypatch.setenv('MV_BPFTRACE_NOBTF', 'bpftrace-0.25')
    with pytest.raises(ValueError, match='not absolute'):
        harness_env.check_nobtf_oracle(_nobtf_pin())


def test_nobtf_oracle_missing_binary_refuses(tmp_path, monkeypatch):
    monkeypatch.setenv('MV_BPFTRACE_NOBTF', str(tmp_path / 'absent'))
    with pytest.raises(ValueError, match='not executable'):
        harness_env.check_nobtf_oracle(_nobtf_pin())


def test_nobtf_oracle_version_drift_refuses(tmp_path, monkeypatch):
    binary = tmp_path / 'bpftrace-0.25'
    _version_script(binary, 'bpftrace v0.24.2')
    monkeypatch.setenv('MV_BPFTRACE_NOBTF', str(binary))
    with pytest.raises(ValueError, match='drift'):
        harness_env.check_nobtf_oracle(_nobtf_pin())


def test_nobtf_oracle_missing_pin_refuses(tmp_path, monkeypatch):
    binary = tmp_path / 'bpftrace-0.25'
    _version_script(binary, _nobtf_pin())
    monkeypatch.setenv('MV_BPFTRACE_NOBTF', str(binary))
    with pytest.raises(ValueError, match='pin is missing'):
        harness_env.check_nobtf_oracle('')


def test_retired_leg_skips_armed_with_rehome(monkeypatch):
    import lifecycle_env
    monkeypatch.setenv('MEMVEIL_VM_LIFECYCLE', '1')
    with pytest.raises(pytest.skip.Exception,
                       match='re-homed to the battery matrix case'):
        lifecycle_env.require_lifecycle_env(
            '/nonexistent-probe',
            retired_to='the battery matrix case')


def test_retired_leg_skips_unarmed_without_probes(monkeypatch):
    import lifecycle_env
    monkeypatch.delenv('MEMVEIL_VM_LIFECYCLE', raising=False)
    with pytest.raises(pytest.skip.Exception):
        lifecycle_env.require_lifecycle_env(
            '/nonexistent-probe',
            retired_to='the battery matrix case')


def test_unretired_leg_still_fails_armed_missing(monkeypatch):
    import lifecycle_env
    monkeypatch.setenv('MEMVEIL_VM_LIFECYCLE', '1')
    with pytest.raises(pytest.fail.Exception,
                       match='armed but missing probes'):
        lifecycle_env.require_lifecycle_env('/nonexistent-probe')


def _load(path):
    loader = importlib.machinery.SourceFileLoader(
        "guest_starter_" + path.name.replace("-", "_").replace(
            ".", "_"), str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_run_owned_guest_does_not_pass_its_stdin_on():
    # A closed socket as stdin makes qemu drop the guest output,
    # and the guest then waits for ever and never powers off.
    child = "import os; print(os.readlink('/proc/self/fd/0'))"
    parent = ("import sys; sys.path.insert(0, %r)\n"
              "from vm_process import run_owned_guest\n"
              "print(run_owned_guest([sys.executable, '-c', %r],"
              " timeout=20).stdout)" % (str(HERE), child))
    ours, theirs = socket.socketpair()
    with ours, theirs:
        done = subprocess.run([sys.executable, "-c", parent],
                              stdin=theirs, capture_output=True,
                              text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == os.devnull


@pytest.mark.parametrize("name", [
    "tools/vm-probe-load", "tools/vm-sweep",
    "tests/vm/capture_durability.py",
    "tests/vm/test_collector_sigkill.py"])
def test_every_guest_starter_closes_stdin(name, tmp_path,
                                          monkeypatch):
    mod = _load(HERE.parent.parent / name)
    calls = []

    def start(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr(mod.subprocess, "run", start)
    monkeypatch.setattr(mod.subprocess, "Popen", start)
    if name.endswith("vm-probe-load"):
        mod.boot("vng", "/kernel", "/test")
    elif name.endswith("vm-sweep"):
        monkeypatch.setattr(mod, "build_test", lambda _: "/test")
        mod.main([__file__])
    elif name.endswith("capture_durability.py"):
        mod.boot("vng", "/config", "v7.0", "case", "nonce",
                 "/disk", "/export", "/qmp", "first", tmp_path)
    else:
        mod.boot("vng", "/config", "v7.0", "case", "nonce",
                 "/export", tmp_path)
    assert len(calls) == 1
    assert calls[0][0][0] == "vng"
    assert calls[0][1].get("stdin") == subprocess.DEVNULL


def _guest_starters():
    """Functions with a vng command that runs something in a guest."""
    root = HERE.parent.parent
    listed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "tests", "tools"],
        capture_output=True, text=True, check=True).stdout.split()
    for name in listed:
        try:
            text = (root / name).read_text()
            known = "--exec" in text or "--memory" in text
            tree = ast.parse(text if known else "")
        except (OSError, SyntaxError, UnicodeDecodeError, ValueError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef,
                                     ast.AsyncFunctionDef)):
                continue
            words = {item.value for item in ast.walk(node)
                     if isinstance(item, ast.Constant)}
            if node.name != "_guest_starters" and (
                    "--exec" in words
                    or {"-r", "--memory"} <= words):
                yield name, node.name, words


def test_every_guest_starter_boots_a_full_machine():
    # The microvm machine of qemu 11.1 does not boot a guest with 2G.
    # This reads the source: an option given only under a condition
    # passes here too.
    found = {(name, function): "--disable-microvm" in words
             for name, function, words in _guest_starters()}
    assert {name for name, _ in found} >= {
        "tests/vm/" + name for name in (
            "capture_durability.py", "disk_ciphers.py",
            "live_campaign.py", "test_attempt_capture.py",
            "test_battery.py", "test_collector_sigkill.py",
            "test_faults.py", "test_heldopen.py",
            "test_late_attach.py", "test_lateattach.py",
            "test_output_stall.py", "test_peer_oracle.py",
            "test_stress_consumer.py", "vm_boot.py")
    } | {"tools/kernel-matrix", "tools/vm-probe-load",
         "tools/vm-sweep"}
    assert [key for key, full in found.items() if not full] == []
