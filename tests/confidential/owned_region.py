#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Test-only native ledger validation and armed disposable-guest transport runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import time

PARAMS = Path('/sys/module/memveil_region_oracle/parameters')
ROW = re.compile(r'epoch=([1-9][0-9]*) ordinal=([12]) direction=(shared|private) pages=([1-9][0-9]*) result=(0|-[1-9][0-9]*|[1-9][0-9]*)')
COUNTERS = {'shared_entry', 'private_entry', 'shared_exit', 'private_exit'}


def native_rows(text, epoch, pages):
    if len(text) > 1024 or not text.endswith('\n'):
        raise ValueError('invalid native ledger framing')
    rows = []
    for i, line in enumerate(text.splitlines(), 1):
        match = ROW.fullmatch(line)
        if not match:
            raise ValueError('invalid native ledger metadata')
        token, ordinal, direction, count, result = match.groups()
        if (int(token) != epoch or int(token) >= 2**64 or int(ordinal) != i
                or direction != ('shared' if i == 1 else 'private')
                or int(count) != pages or not 1 <= pages <= 256
                or not -(2**31) <= int(result) < 2**31):
            raise ValueError('native ledger identity/order mismatch')
        rows.append((direction, count, int(result)))
    return rows


def parse_ledger(text, epoch, pages):
    rows = native_rows(text, epoch, pages)
    if len(rows) != 2 or any(row[2] != 0 for row in rows):
        raise ValueError('native sequence incomplete or failed; no successful gate')
    return rows


def parse_counts(text):
    if len(text) > 65536:
        raise ValueError('counter output exceeded bound')
    counts = {}
    for line in text.splitlines():
        item = json.loads(line)
        if not isinstance(item, dict):
            raise ValueError('invalid tracer document')
        if item.get('type') == 'attached_probes' and item.get('data', {}).get('probes') == 4:
            continue
        if item.get('type') != 'map' or not isinstance(item.get('data'), dict):
            raise ValueError('unexpected tracer output or loss')
        for name, value in item['data'].items():
            key = name.removeprefix('@')
            if name != '@' + key or key not in COUNTERS or key in counts or type(value) is not int or value != 1:
                raise ValueError('missing, duplicate or foreign native count')
            counts[key] = str(value)
    if set(counts) != COUNTERS:
        raise ValueError('incomplete independent counters')
    return counts


def compare_observations(native, observations, caller):
    if not isinstance(observations, list) or len(native) != len(observations):
        raise ValueError('observation count mismatch')
    for wanted, row in zip(native, observations):
        if (not isinstance(row, dict) or set(row) != {'direction', 'pages', 'result', 'caller'}
                or row['caller'] != caller or type(row['result']) is not int
                or (row['direction'], row['pages'], row['result']) != wanted):
            raise ValueError('foreign, ambiguous or mismatched observation')


# Capture-to-ledger direction map for the shipping conversion
# witness: the oracle ledger names the conversion outcome
# (shared/private) while matched journal events name the
# request (decrypt/encrypt). set_memory_decrypted shares,
# set_memory_encrypted restores to private.
WITNESS_LEDGER_DIRECTION = {"decrypt": "shared", "encrypt": "private"}

# Bounds for retained witness artifacts: the worker interval
# is one small JSON document, the capture is one bounded
# matched-event list with quality and interval.
WITNESS_WORKER_BYTES_CAP = 4096
WITNESS_CAPTURE_BYTES_CAP = 65536


def _witness_window_ok(window):
    return (type(window) is str and window.isascii()
            and window.isdigit() and len(window) <= 20
            and 1 <= int(window) < 2 ** 64
            and str(int(window)) == window)


def parse_witness_worker(data):
    """Parse the independently recorded worker interval.

    data: retained bytes of one JSON document
    {"window": canonical nonzero u64 decimal (the oracle
    epoch the worker drove), "pages": driven pages 1..256,
    "start_ns"/"end_ns": runner-measured start/end
    monotonic nanoseconds, u64 with start <= end}.
    Returns (window, pages, start_ns, end_ns); every
    malformation raises ValueError naming the interval.
    """
    if type(data) is not bytes or len(data) > WITNESS_WORKER_BYTES_CAP:
        raise ValueError('witness worker interval malformed')
    try:
        doc = json.loads(data.decode('utf-8'))
    except (UnicodeError, ValueError):
        raise ValueError('witness worker interval malformed') from None
    if not isinstance(doc, dict) or set(doc) != {'window', 'pages', 'start_ns', 'end_ns'}:
        raise ValueError('witness worker interval malformed')
    window, pages, start, end = doc['window'], doc['pages'], doc['start_ns'], doc['end_ns']
    if not _witness_window_ok(window):
        raise ValueError('witness worker interval malformed')
    if type(pages) is not int or not 1 <= pages <= 256:
        raise ValueError('witness worker interval malformed')
    if (type(start) is not int or type(end) is not int
            or not 0 <= start < 2 ** 64 or not 0 <= end < 2 ** 64
            or start > end):
        raise ValueError('witness worker interval malformed')
    return window, pages, start, end


def parse_witness_capture(data):
    """Parse the retained capture for the witness.

    data: retained bytes of one JSON document {"window":
    canonical nonzero u64 decimal (the admission epoch),
    "events": ordered matched events [{"direction":
    decrypt/encrypt, "pages"/"result": signed 32-bit,
    "exit_ns": u64 exit monotonic nanoseconds}],
    "invalid_records": int, "counters_readable"/
    "terminal_loss_known"/"quiescence_observed"/
    "missed_callbacks_observable": bools (the quality
    measured from that same capture),
    "capture_start_ns"/"capture_end_ns": u64 capture
    interval with start <= end}. Returns (window, events,
    invalid_records, counters_readable,
    terminal_loss_known, quiescence_observed,
    missed_callbacks_observable, capture_start_ns,
    capture_end_ns); every malformation raises ValueError
    naming the capture bytes.
    """
    if type(data) is not bytes or len(data) > WITNESS_CAPTURE_BYTES_CAP:
        raise ValueError('witness capture bytes malformed')
    try:
        doc = json.loads(data.decode('utf-8'))
    except (UnicodeError, ValueError):
        raise ValueError('witness capture bytes malformed') from None
    if (not isinstance(doc, dict)
            or set(doc) != {'window', 'events', 'invalid_records',
                            'counters_readable',
                            'terminal_loss_known',
                            'quiescence_observed',
                            'missed_callbacks_observable',
                            'capture_start_ns', 'capture_end_ns'}):
        raise ValueError('witness capture bytes malformed')
    if not _witness_window_ok(doc['window']):
        raise ValueError('witness capture bytes malformed')
    events = doc['events']
    if not isinstance(events, list):
        raise ValueError('witness capture bytes malformed')
    for event in events:
        if (not isinstance(event, dict)
                or set(event) != {'direction', 'pages', 'result', 'exit_ns'}):
            raise ValueError('witness capture bytes malformed')
        if (type(event['direction']) is not str
                or event['direction'] not in WITNESS_LEDGER_DIRECTION
                or type(event['pages']) is not int
                or type(event['result']) is not int
                or not -(2 ** 31) <= event['pages'] < 2 ** 31
                or not -(2 ** 31) <= event['result'] < 2 ** 31
                or type(event['exit_ns']) is not int
                or not 0 <= event['exit_ns'] < 2 ** 64):
            raise ValueError('witness capture bytes malformed')
    if (type(doc['invalid_records']) is not int
            or type(doc['counters_readable']) is not bool
            or type(doc['terminal_loss_known']) is not bool
            or type(doc['quiescence_observed']) is not bool
            or type(doc['missed_callbacks_observable']) is not bool):
        raise ValueError('witness capture bytes malformed')
    start, end = doc['capture_start_ns'], doc['capture_end_ns']
    if (type(start) is not int or type(end) is not int
            or not 0 <= start < 2 ** 64 or not 0 <= end < 2 ** 64
            or start > end):
        raise ValueError('witness capture bytes malformed')
    return (doc['window'], events, doc['invalid_records'],
            doc['counters_readable'], doc['terminal_loss_known'],
            doc['quiescence_observed'],
            doc['missed_callbacks_observable'], start, end)


def check_conversion_witness(worker_bytes, capture_bytes, ledger_text, tracer_text):
    """Retained-capture ordered witness over one worker interval.

    worker_bytes: retained bytes of the independently
    recorded worker interval (see parse_witness_worker):
    the epoch the worker drove, the driven pages, and the
    runner-measured start/end monotonic nanoseconds. The
    driven window is this epoch, never a caller label.
    capture_bytes: retained bytes of the journal capture
    (see parse_witness_capture): the admission window, the
    ordered matched events with exit timestamps, the
    quality measured from that same capture, and the
    capture interval. Tuples and quality derive from these
    bytes, never from caller tuples.
    ledger_text: native ledger text for that window, parsed
    here with the worker epoch and pages.
    tracer_text: independent tracer output measured while
    running that worker, parsed here (four counters).

    The capture window must equal the worker window; the
    capture interval must span the worker interval, and
    every event must exit inside the worker interval — so
    the capture provably observed this execution. A
    different retained capture refuses even when its tuples
    would otherwise match. The mapped capture sequence
    must equal the ledger sequence element for element
    (order and cardinality significant); every tracer
    counter must read exactly 1; invalid records must be
    absent with readable counters; and the producer's
    unknowns (terminal loss, quiescence, missed callbacks)
    must stay unknown — unknown is not zero, so a claimed
    value never verifies. Returns None; every mismatch
    raises a named ValueError.
    """
    worker_window, worker_pages, worker_start, worker_end = \
        parse_witness_worker(worker_bytes)
    (capture_window, events, invalid_records,
     counters_readable, terminal_loss_known,
     quiescence_observed, missed_callbacks_observable,
     capture_start, capture_end) = \
        parse_witness_capture(capture_bytes)
    if capture_window != worker_window:
        raise ValueError('witness capture from another window')
    if not (capture_start <= worker_start and worker_end <= capture_end):
        raise ValueError('witness capture does not span worker execution')
    for event in events:
        if not worker_start <= event['exit_ns'] <= worker_end:
            raise ValueError('witness event outside worker interval')
    mapped = [(WITNESS_LEDGER_DIRECTION[event['direction']],
               str(event['pages']), event['result'])
              for event in events]
    if type(ledger_text) is not str:
        raise ValueError('witness ledger text malformed')
    epochs = re.findall(r'epoch=([0-9]+)', ledger_text)
    if not epochs or any(epoch != worker_window for epoch in epochs):
        raise ValueError('witness ledger from another window')
    try:
        rows = parse_ledger(ledger_text, int(worker_window), worker_pages)
    except ValueError as exc:
        raise ValueError(
            'witness ledger tuples missing or malformed') from exc
    if len(mapped) != len(rows):
        raise ValueError(
            'witness capture tuple count differs from ledger')
    if mapped != rows:
        raise ValueError(
            'witness capture tuple sequence differs from ledger')
    if type(tracer_text) is not str:
        raise ValueError(
            'witness tracer counters are not exactly one per hook')
    try:
        counters = parse_counts(tracer_text)
    except ValueError as exc:
        raise ValueError(
            'witness tracer counters are not exactly one per hook') from exc
    if (not isinstance(counters, dict) or set(counters) != COUNTERS
            or any(value != '1' for value in counters.values())):
        raise ValueError(
            'witness tracer counters are not exactly one per hook')
    if invalid_records != 0:
        raise ValueError('witness invalid wire records present')
    if counters_readable is not True:
        raise ValueError('witness counters unreadable')
    if terminal_loss_known is not False:
        raise ValueError(
            'witness terminal loss claimed without evidence')
    if quiescence_observed is not False:
        raise ValueError(
            'witness quiescence claimed without observation')
    if missed_callbacks_observable is not False:
        raise ValueError(
            'witness missed callbacks claimed observable')
    return None


def verify_tracer_stable(tracer, before):
    """Re-measure the bound tracer and refuse on drift.

    tracer names the controller-resolved executable;
    before is the pre-collection digest. The journal gate
    binds the digest before collection and re-verifies
    after the per-CPU pass (which runs after the
    transport's own digest check): changed bytes refuse
    here, so the export never carries a stale transport
    digest over a swapped tracer. Returns the re-measured
    digest.
    """
    after = digest(tracer)
    if after != before:
        raise ValueError('tracer bytes changed during per-CPU pass')
    return after


def digest(path):
    value = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def shipped_file(*parts):
    """Resolve a repo-relative shipped file nested-first, flat fallback.

    In the host repo tree the files live nested above this helper
    (tests/confidential/owned_region.py -> tests/<parts...>); the
    journal gate ships the guest files FLAT beside this script, so
    fall back to the script's own directory + basename. In-repo
    callers resolve the nested path exactly as before. The nested
    path is taken ONLY at the repo shape (tests/confidential/);
    anywhere else (e.g. a flat stage under a world-writable
    parent) only the shipped sibling resolves, so a planted
    parent tree can never win. When both are absent the nested
    path is returned on the repo shape (else the flat one) so the
    read fails loudly.
    """
    base = Path(__file__).resolve().parent
    repo_shaped = base.name == "confidential" and \
        base.parent.name == "tests"
    nested = base.parent.joinpath(*parts)
    if repo_shaped and nested.is_file():
        return nested
    flat = base / Path(*parts).name
    if flat.is_file():
        return flat
    return nested if repo_shaped else flat


def save_new(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def guest_guard():
    if os.environ.get('MEMVEIL_OWNED_REGION_GUEST') != '1':
        raise ValueError('requires MEMVEIL_OWNED_REGION_GUEST=1 inside an owned disposable guest')
    if os.geteuid() != 0 or not Path('/sys/kernel/btf/vmlinux').is_file():
        raise ValueError('guest root and readable kernel BTF required')


def command(value):
    with open(PARAMS / 'command', 'w') as stream:
        stream.write(value + '\n')


def worker(args):
    guest_guard()
    if PARAMS.parent.exists():
        raise ValueError('existing module is not owned by this run')
    loaded = False
    cleanup = 'not_loaded'
    ledger = ''
    failure = False
    try:
        subprocess.run(['insmod', str(args.module), 'mv_region_oracle_arm=1',
                        f'mv_region_oracle_pages={args.pages}', f'mv_region_oracle_epoch={args.epoch}'],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        loaded = True
        command('share')
        ledger = (PARAMS / 'ledger').read_text()
        if native_rows(ledger, args.epoch, args.pages) != [('shared', str(args.pages), 0)]:
            raise ValueError('retained phase did not reach exactly one successful native request')
        if int((PARAMS.parent / 'refcnt').read_text()) < 1:
            raise ValueError('retained allocation lacks module ownership')
        time.sleep(args.retain_seconds)
        command('restore')
        ledger = (PARAMS / 'ledger').read_text()
        parse_ledger(ledger, args.epoch, args.pages)
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
        failure = True
    finally:
        if not loaded and PARAMS.parent.exists():
            cleanup = 'unproved_reboot_required'
            failure = True
        if loaded:
            # Restore only a never-restored retained range; failed restores are terminal.
            try:
                ledger = (PARAMS / 'ledger').read_text()
                rows = native_rows(ledger, args.epoch, args.pages) if ledger else []
                if len(rows) == 1:
                    try:
                        command('restore')
                    except OSError:
                        failure = True
                    ledger = (PARAMS / 'ledger').read_text()
                    rows = native_rows(ledger, args.epoch, args.pages)
                if not rows or (len(rows) == 2 and rows[-1][2] == 0):
                    subprocess.run(['rmmod', 'memveil_region_oracle'], check=True,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
                    if PARAMS.parent.exists():
                        raise ValueError('module survived normal removal')
                    cleanup = 'unloaded'
                else:
                    cleanup = 'quarantined_reboot_required'
                    failure = True
            except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
                cleanup = 'unproved_reboot_required'
                failure = True
        # Only validated allowlisted rows cross the evidence boundary.
        try:
            rows = native_rows(ledger, args.epoch, args.pages) if ledger else []
        except ValueError:
            rows = []
            failure = True
        save_new(args.output, {'epoch': str(args.epoch), 'pages': str(args.pages),
                              'rows': rows, 'cleanup': cleanup,
                              'retained_seconds': str(args.retain_seconds),
                              'status': 'FAIL' if failure else 'PASS'})
    return 1 if failure else 0


def bpf_program(pages):
    return f'''
kprobe:set_memory_decrypted /pid == cpid && arg1 == {pages}/ {{ @shared_entry = count(); }}
kprobe:set_memory_encrypted /pid == cpid && arg1 == {pages}/ {{ @private_entry = count(); }}
kretprobe:set_memory_decrypted /pid == cpid && retval == 0/ {{ @shared_exit = count(); }}
kretprobe:set_memory_encrypted /pid == cpid && retval == 0/ {{ @private_exit = count(); }}
'''


def resolve_tracer(raw):
    """Resolve the controller-supplied tracer to canonical bytes.

    The tracer arrives as an explicit absolute path (never a
    bare command name): it must exist as a regular file, and
    the canonical path is what every invocation below
    executes and what the digest binds. A missing, relative,
    or non-regular tracer refuses before any collection.
    """
    if not raw:
        raise ValueError('tracer executable required (--tracer PATH)')
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise ValueError('tracer path must be absolute')
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        raise ValueError('tracer executable missing') from None
    if not resolved.is_file() or resolved.is_symlink():
        raise ValueError('tracer is not a regular file')
    return resolved


def transport(args):
    guest_guard()
    if not args.module.is_file() or PARAMS.parent.exists():
        raise ValueError('module missing or an existing module is not owned by this run')
    if not 1 <= args.pages <= 256 or not 3 <= args.cycles <= 10 or not 1 <= args.retain_seconds <= 3:
        raise ValueError('pages/cycles/retention outside bounded test limits')
    # This runner accepts only an ordinary guest; real platform admission is separate.
    flags = Path('/proc/cpuinfo').read_text()
    if any(flag in flags.split() for flag in ('sev', 'sev_snp', 'tdx_guest')):
        raise ValueError('ordinary transport runner refuses confidential CPU capabilities')
    tracer = resolve_tracer(getattr(args, 'tracer', None))
    version = subprocess.run([str(tracer), '--version'], capture_output=True, text=True, check=True).stdout.strip()
    lock = json.loads(shipped_file('vm', 'kernels.lock.json').read_text())
    if version != lock['tools']['bpftrace']:
        raise ValueError('tracer version differs from the repository lock')
    tracer_digest = digest(tracer)
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    results = []
    for cycle in range(args.cycles):
        for retained in (0, args.retain_seconds):
            epoch = secrets.randbelow(2**64 - 1) + 1
            target = args.output / f'cycle-{cycle}-{retained}.json'
            child = [sys.executable, str(Path(__file__).resolve()), '--worker', '--module', str(args.module.resolve()),
                     '--output', str(target.resolve()), '--epoch', str(epoch), '--pages', str(args.pages),
                     '--retain-seconds', str(retained)]
            proc = subprocess.run([str(tracer), '-f', 'json', '-e', bpf_program(args.pages), '-c', shlex.join(child)],
                                  capture_output=True, text=True, timeout=120)
            if proc.returncode or proc.stderr.strip():
                raise ValueError('tracer or worker failed; inspect sanitized worker receipt, reboot if cleanup unproved')
            counts = parse_counts(proc.stdout)
            receipt = json.loads(target.read_text())
            if receipt['status'] != 'PASS' or receipt['cleanup'] != 'unloaded':
                raise ValueError('worker or cleanup did not pass')
            results.append({'epoch': str(epoch), 'retained_seconds': str(retained), 'counts': counts,
                            'receipt_sha256': digest(target), 'receipt': target.name})
    if digest(tracer) != tracer_digest:
        raise ValueError('tracer bytes changed during collection')
    save_new(args.output / 'transport.json', {
        'schema': 'memveil-owned-transport/1', 'status': 'PASS',
        'semantics': 'ordinary_noop_transport_only', 'kernel_release': os.uname().release,
        'btf_sha256': digest('/sys/kernel/btf/vmlinux'), 'module_sha256': digest(args.module),
        'runner_sha256': digest(__file__),
        'oracle_source_sha256': digest(shipped_file('kernel', 'memveil_region_oracle.c')), 'pages': str(args.pages), 'cycles': results,
        'bpftrace_version': version, 'bpftrace_sha256': tracer_digest,
        'shared_hook_blind_spot': True, 'state_claim': 'unavailable'})
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--module', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--pages', type=int, default=3)
    parser.add_argument('--cycles', type=int, default=3)
    parser.add_argument('--retain-seconds', type=int, default=1)
    parser.add_argument('--tracer', default=None,
                        help='absolute path to the tracer executable '
                             '(transport only; required)')
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--epoch', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        return worker(args) if args.worker else transport(args)
    except (OSError, ValueError, subprocess.SubprocessError):
        print('FAIL owned-region: prerequisites, transport or cleanup unproved; preserve sanitized receipts; never force unload', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
