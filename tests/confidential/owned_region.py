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

# The witness joins one successful two-conversion drive (share
# then restore): a clean capture pins exactly two entries,
# exits, and matched results.
WITNESS_DRIVE_TUPLES = 2

# Bounds for retained witness artifacts: the worker receipt,
# the shipping session, and the tracer artifact are one JSON
# document each; the shipping events are newline-delimited
# JSON.
WITNESS_WORKER_BYTES_CAP = 4096
WITNESS_SESSION_BYTES_CAP = 65536
WITNESS_EVENTS_BYTES_CAP = 65536
WITNESS_TRACER_BYTES_CAP = 131072


def _witness_u64(value):
    return (type(value) is str and value.isascii()
            and value.isdigit() and len(value) <= 20
            and int(value) < 2 ** 64
            and str(int(value)) == value)


def _witness_epoch_ok(value):
    return _witness_u64(value) and value != "0"


def _witness_json_object(data, cap, what):
    if type(data) is not bytes or len(data) > cap:
        raise ValueError('witness %s malformed' % what)
    try:
        doc = json.loads(data.decode('utf-8'))
    except (UnicodeError, ValueError):
        raise ValueError('witness %s malformed' % what) from None
    if not isinstance(doc, dict):
        raise ValueError('witness %s malformed' % what)
    return doc


def parse_witness_worker(data):
    """Parse the retained worker receipt for the witness.

    data: retained bytes of the worker receipt JSON document
    (the shape the guest worker retains: epoch, pages, rows,
    cleanup, retained_seconds, status, start_ns, end_ns).
    start_ns/end_ns are the worker-measured start/end
    monotonic nanoseconds on the capture clock. Returns
    (epoch, pages, start_ns, end_ns) with epoch/pages as
    canonical strings and the interval as ints. A well-formed
    receipt for a failed run refuses with the run verdict;
    every malformation raises ValueError naming the receipt.
    """
    doc = _witness_json_object(data, WITNESS_WORKER_BYTES_CAP,
                               'worker receipt')
    if set(doc) != {'epoch', 'pages', 'rows', 'cleanup',
                    'retained_seconds', 'status',
                    'start_ns', 'end_ns'}:
        raise ValueError('witness worker receipt malformed')
    if doc['status'] != 'PASS' or doc['cleanup'] != 'unloaded':
        raise ValueError('witness worker run did not pass')
    epoch, pages = doc['epoch'], doc['pages']
    if not _witness_epoch_ok(epoch):
        raise ValueError('witness worker receipt malformed')
    if not _witness_u64(pages) or not 1 <= int(pages) <= 256:
        raise ValueError('witness worker receipt malformed')
    rows = doc['rows']
    if (not isinstance(rows, list) or len(rows) != 2
            or any(not isinstance(row, list) or len(row) != 3
                   or type(row[0]) is not str
                   or type(row[1]) is not str
                   or type(row[2]) is not int
                   for row in rows)
            or rows != [['shared', pages, 0],
                        ['private', pages, 0]]):
        raise ValueError('witness worker receipt malformed')
    retained = doc['retained_seconds']
    if not _witness_u64(retained) or not 0 <= int(retained) <= 3:
        raise ValueError('witness worker receipt malformed')
    start, end = doc['start_ns'], doc['end_ns']
    if (not _witness_u64(start) or not _witness_u64(end)
            or int(start) > int(end)):
        raise ValueError('witness worker receipt malformed')
    return epoch, pages, int(start), int(end)


def parse_witness_session(data):
    """Parse the retained shipping session for the witness.

    data: retained bytes of the shipping session.json 0.2.0
    document. The witness reads the capture window and
    finalization, the journal epoch, the admission and
    observation interval, the terminal counters with their
    reasons, the closure fact, the stop quiescence fact, and
    the detail/terminal quality — other session fields are
    not consumed. Returns (session_id, window_start,
    window_end, epoch, admission_start, admission_end) with
    the ids as strings and the timestamps as ints, after
    enforcing a finalized capture, the window/observation
    agreement, clean measured counters, the unproved closure,
    and the retained unknowns. Unfinalized, unknown-admission,
    stitched, dirty, and claimed-unknown sessions refuse with
    their own verdicts; every malformation raises ValueError
    naming the session bytes.
    """
    doc = _witness_json_object(data, WITNESS_SESSION_BYTES_CAP,
                               'session bytes')
    try:
        capture = doc['capture']
        window = capture['window']
        journal = doc['journal']
        counters = journal['counters']
        reasons = journal['counter_reasons']
        stop = doc['stop']
        quality = doc['quality']
        detail = quality['detail']
        terminal = quality['terminal']
    except (KeyError, TypeError):
        raise ValueError('witness session bytes malformed') from None
    if (not isinstance(capture, dict)
            or not isinstance(window, dict)
            or not isinstance(journal, dict)
            or not isinstance(counters, dict)
            or not isinstance(reasons, dict)
            or not isinstance(stop, dict)
            or not isinstance(quality, dict)
            or not isinstance(detail, dict)
            or not isinstance(terminal, dict)):
        raise ValueError('witness session bytes malformed')
    if doc.get('schema_version') != '0.2.0':
        raise ValueError('witness session bytes malformed')
    session_id = doc.get('session_id')
    if type(session_id) is not str or not session_id:
        raise ValueError('witness session bytes malformed')
    start, end = window.get('start_ns'), window.get('end_ns')
    if (not _witness_u64(start) or not _witness_u64(end)
            or int(start) > int(end)):
        raise ValueError('witness session bytes malformed')
    if 'finalized' not in capture:
        raise ValueError('witness session bytes malformed')
    if capture['finalized'] is not True:
        raise ValueError('witness capture not finalized')
    epoch = journal.get('epoch')
    if not _witness_epoch_ok(epoch):
        raise ValueError('witness session bytes malformed')
    for key in ('admission_start_ns', 'admission_end_ns',
                'admission_start_reason', 'admission_end_reason',
                'observation_end_ns'):
        if key not in journal:
            raise ValueError('witness session bytes malformed')
    admission_start = journal['admission_start_ns']
    admission_end = journal['admission_end_ns']
    if (admission_start is None or admission_end is None
            or journal['admission_start_reason'] is not None
            or journal['admission_end_reason'] is not None):
        # A known timestamp carries a null reason and
        # conversely; unknown admission cannot witness matched
        # results.
        if ((admission_start is None)
                == (journal['admission_start_reason'] is None)
                or (admission_end is None)
                == (journal['admission_end_reason'] is None)):
            raise ValueError('witness session bytes malformed')
        raise ValueError('witness admission window unknown')
    if (not _witness_u64(admission_start)
            or not _witness_u64(admission_end)
            or int(admission_start) > int(admission_end)):
        raise ValueError('witness session bytes malformed')
    observation_end = journal.get('observation_end_ns')
    if not _witness_u64(observation_end):
        raise ValueError('witness session bytes malformed')
    if observation_end != end:
        raise ValueError('witness capture window inconsistent')
    want = {'entries': '2', 'exits': '2', 'matched_results': '2',
            'unmatched_exits': '0', 'censored': '0',
            'operation_exhaustion': '0',
            'nesting_exhaustion': '0', 'token_exhaustion': '0',
            'ring_drops': '0', 'invalid_records': '0'}
    for name, value in want.items():
        if name not in counters or name not in reasons:
            raise ValueError('witness session bytes malformed')
        if (counters[name] is None) == (reasons[name] is None):
            raise ValueError('witness session bytes malformed')
        if counters[name] is None:
            raise ValueError('witness counters unreadable')
        if counters[name] != value:
            if name == 'invalid_records':
                raise ValueError(
                    'witness invalid wire records present')
            raise ValueError(
                'witness session counters disagree with ledger')
    if 'missed_callbacks' not in counters \
            or 'missed_callbacks' not in reasons:
        raise ValueError('witness session bytes malformed')
    if counters['missed_callbacks'] is not None \
            or reasons['missed_callbacks'] != 'not_observable':
        # Unknown is not zero: without an observable counter
        # the value stays null, so any claimed value — even
        # zero — never verifies.
        if counters['missed_callbacks'] is not None \
                and reasons['missed_callbacks'] is None:
            raise ValueError(
                'witness missed callbacks claimed observable')
        raise ValueError('witness session bytes malformed')
    closure = journal.get('closure')
    if closure == 'unproved':
        if journal.get('closure_evidence') is not None:
            raise ValueError('witness session bytes malformed')
    elif closure == 'proved':
        raise ValueError('witness closure claimed without evidence')
    else:
        raise ValueError('witness session bytes malformed')
    quiescence = stop.get('quiescence_observed')
    if quiescence is True:
        raise ValueError(
            'witness quiescence claimed without observation')
    if quiescence is not False:
        raise ValueError('witness session bytes malformed')
    detail_status = detail.get('status')
    detail_loss = detail.get('loss_count')
    if detail_status != 'complete_for_scope' or detail_loss != '0':
        if detail_status not in ('complete_for_scope', 'partial',
                                 'unavailable',
                                 'not_applicable'):
            raise ValueError('witness session bytes malformed')
        if detail_loss is not None \
                and not _witness_u64(detail_loss):
            raise ValueError('witness session bytes malformed')
        raise ValueError('witness detail loss present')
    terminal_loss = terminal.get('loss_count')
    if terminal_loss is not None:
        if not _witness_u64(terminal_loss):
            raise ValueError('witness session bytes malformed')
        raise ValueError(
            'witness terminal loss claimed without evidence')
    return (session_id, int(start), int(end), epoch,
            int(admission_start), int(admission_end))


def parse_witness_events(data):
    """Parse the retained shipping events for the witness.

    data: retained bytes of the events.ndjson 0.2.0 document:
    newline-delimited matched transition-result events. Every
    line must be a well-formed observed matched event with a
    contiguous sequence from 0, a unique nonzero operation
    token, entry at or before exit, consistent sizes, and a
    non-owned caller. Returns the events in seq order as
    (direction, pages, result, ts_ns, entry_ns, epoch,
    session_id) with pages/result as ints, timestamps as
    ints, and the rest as strings. Foreign kinds and owned
    callers refuse with their own verdicts; every
    malformation raises ValueError naming the events bytes.
    Session, window, and interval joins run in the checker,
    not here.
    """
    if type(data) is not bytes or len(data) > WITNESS_EVENTS_BYTES_CAP:
        raise ValueError('witness events bytes malformed')
    try:
        text = data.decode('utf-8')
    except UnicodeError:
        raise ValueError('witness events bytes malformed') from None
    events = []
    seen_tokens = set()
    for seq, line in enumerate(text.splitlines()):
        try:
            event = json.loads(line)
        except ValueError:
            raise ValueError('witness events bytes malformed') from None
        if not isinstance(event, dict):
            raise ValueError('witness events bytes malformed')
        kind = event.get('kind')
        if kind != 'transition_result':
            if type(kind) is not str:
                raise ValueError('witness events bytes malformed')
            raise ValueError('witness foreign event kind present')
        try:
            source = event['source']
            payload = event['data']
            caller = payload['caller']
        except (KeyError, TypeError):
            raise ValueError('witness events bytes malformed') from None
        if (not isinstance(source, dict)
                or not isinstance(payload, dict)
                or not isinstance(caller, dict)):
            raise ValueError('witness events bytes malformed')
        if event.get('schema_version') != '0.2.0' \
                or event.get('seq') != str(seq):
            raise ValueError('witness events bytes malformed')
        session = event.get('session_id')
        if type(session) is not str or not session:
            raise ValueError('witness events bytes malformed')
        stamp = event.get('ts_ns')
        if not _witness_u64(stamp):
            raise ValueError('witness events bytes malformed')
        if source.get('measurement') != 'observed' \
                or source.get('correlation') != 'direct':
            raise ValueError('witness events bytes malformed')
        direction = payload.get('direction')
        if direction not in WITNESS_LEDGER_DIRECTION:
            raise ValueError('witness events bytes malformed')
        if payload.get('requested_state') \
                != WITNESS_LEDGER_DIRECTION[direction]:
            raise ValueError('witness events bytes malformed')
        pages = payload.get('requested_native_pages')
        if type(pages) is not int \
                or not -(2 ** 31) <= pages < 2 ** 31:
            raise ValueError('witness events bytes malformed')
        if pages < 0:
            if payload.get('requested_pages') is not None \
                    or payload.get('requested_bytes') is not None \
                    or payload.get('size_reason') \
                    != 'invalid_native_pages':
                raise ValueError('witness events bytes malformed')
        elif payload.get('requested_pages') != str(pages) \
                or payload.get('requested_bytes') \
                != str(pages * 4096) \
                or payload.get('size_reason') is not None:
            raise ValueError('witness events bytes malformed')
        if payload.get('page_size') != '4096':
            raise ValueError('witness events bytes malformed')
        result = payload.get('native_result')
        if type(result) is not int \
                or not -(2 ** 31) <= result < 2 ** 31:
            raise ValueError('witness events bytes malformed')
        if payload.get('membership') != 'admitted':
            raise ValueError('witness events bytes malformed')
        token = payload.get('operation_token')
        if not _witness_epoch_ok(token) or token in seen_tokens:
            raise ValueError('witness events bytes malformed')
        seen_tokens.add(token)
        entry = payload.get('entry_ns')
        if not _witness_u64(entry) or int(entry) > int(stamp):
            raise ValueError('witness events bytes malformed')
        event_epoch = payload.get('epoch')
        if not _witness_epoch_ok(event_epoch):
            raise ValueError('witness events bytes malformed')
        if payload.get('region') is not None \
                or payload.get('region_reason') \
                != 'request_only_source' \
                or payload.get('effect') != 'request_only':
            raise ValueError('witness events bytes malformed')
        caller_status = caller.get('status')
        if caller_status not in ('disabled', 'unresolved'):
            if caller_status == 'resolved':
                raise ValueError(
                    'witness owned caller label present')
            raise ValueError('witness events bytes malformed')
        if caller.get('class') is not None \
                or caller.get('label') is not None:
            raise ValueError('witness events bytes malformed')
        events.append((direction, pages, result, int(stamp),
                       int(entry), event_epoch, session))
    return events


def parse_witness_tracer(data):
    """Parse the retained tracer artifact for the witness.

    data: retained bytes of one JSON document {"start_ns"/
    "end_ns": runner-measured start/end monotonic nanoseconds
    on the capture clock, "output": the raw tracer output
    measured across them}. Returns (start_ns, end_ns, counts)
    with the interval as ints and the four counters parsed
    here. Every malformation raises ValueError naming the
    tracer document; counter failures name the counters.
    """
    doc = _witness_json_object(data, WITNESS_TRACER_BYTES_CAP,
                               'tracer document')
    if set(doc) != {'start_ns', 'end_ns', 'output'}:
        raise ValueError('witness tracer document malformed')
    start, end = doc['start_ns'], doc['end_ns']
    if (not _witness_u64(start) or not _witness_u64(end)
            or int(start) > int(end)):
        raise ValueError('witness tracer document malformed')
    output = doc['output']
    if type(output) is not str:
        raise ValueError('witness tracer document malformed')
    try:
        counts = parse_counts(output)
    except ValueError as exc:
        raise ValueError(
            'witness tracer counters are not exactly one per hook') from exc
    if (not isinstance(counts, dict) or set(counts) != COUNTERS
            or any(value != '1' for value in counts.values())):
        raise ValueError(
            'witness tracer counters are not exactly one per hook')
    return int(start), int(end), counts


def check_conversion_witness(worker_bytes, session_bytes,
                             events_bytes, ledger_text,
                             tracer_bytes):
    """Retained-capture ordered witness over one worker interval.

    worker_bytes: retained bytes of the worker receipt (see
    parse_witness_worker): the epoch the worker drove, the
    driven pages, and the worker-measured start/end
    monotonic nanoseconds. The driven window is this epoch,
    never a caller label.
    session_bytes: retained bytes of the shipping session
    (see parse_witness_session): the capture window, the
    journal epoch/admission/observation, the terminal
    counters, the closure fact, and the quality. The window
    and quality derive from these bytes, never from caller
    tuples.
    events_bytes: retained bytes of the shipping events (see
    parse_witness_events): the matched transition results in
    seq order with exit/entry timestamps. Tuples derive from
    these bytes, never from caller tuples.
    ledger_text: native ledger text for that window, parsed
    here with the worker epoch and pages.
    tracer_bytes: retained bytes of the tracer artifact (see
    parse_witness_tracer): the runner-measured tracer
    interval plus the raw tracer output, parsed here (four
    counters).

    The session epoch must equal the worker epoch; the
    session window must span the worker interval; every event
    must name the session and epoch, exit inside the session
    window and the worker interval, and enter inside the
    half-open admission window — so the capture provably
    observed this execution. A different retained capture
    refuses even when its tuples would otherwise match. The
    mapped event sequence must equal the ledger sequence
    element for element (order and cardinality significant);
    the tracer interval must span the worker interval on the
    same clock, and every tracer counter must read exactly 1.
    Returns None; every mismatch raises a named ValueError.
    """
    worker_epoch, worker_pages, worker_start, worker_end = \
        parse_witness_worker(worker_bytes)
    (session_id, window_start, window_end, capture_epoch,
     admission_start, admission_end) = \
        parse_witness_session(session_bytes)
    if capture_epoch != worker_epoch:
        raise ValueError('witness capture from another window')
    if not (window_start <= worker_start
            and worker_end <= window_end):
        raise ValueError('witness capture does not span worker execution')
    events = parse_witness_events(events_bytes)
    mapped = []
    for direction, pages, result, stamp, entry, event_epoch, \
            event_session in events:
        if event_session != session_id:
            raise ValueError('witness event from another session')
        if event_epoch != worker_epoch:
            raise ValueError('witness capture from another window')
        if not window_start <= stamp < window_end:
            raise ValueError('witness event outside capture window')
        if not worker_start <= stamp <= worker_end:
            raise ValueError('witness event outside worker interval')
        if not admission_start <= entry < admission_end:
            raise ValueError(
                'witness event entry outside admission window')
        mapped.append((WITNESS_LEDGER_DIRECTION[direction],
                       str(pages), result))
    if type(ledger_text) is not str:
        raise ValueError('witness ledger text malformed')
    epochs = re.findall(r'epoch=([0-9]+)', ledger_text)
    if not epochs or any(epoch != worker_epoch for epoch in epochs):
        raise ValueError('witness ledger from another window')
    try:
        rows = parse_ledger(ledger_text, int(worker_epoch),
                            int(worker_pages))
    except ValueError as exc:
        raise ValueError(
            'witness ledger tuples missing or malformed') from exc
    if len(mapped) != len(rows):
        raise ValueError(
            'witness capture tuple count differs from ledger')
    if mapped != rows:
        raise ValueError(
            'witness capture tuple sequence differs from ledger')
    tracer_start, tracer_end, counts = \
        parse_witness_tracer(tracer_bytes)
    if not (tracer_start <= worker_start
            and worker_end <= tracer_end):
        raise ValueError('witness tracer does not span worker execution')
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
    # The worker interval on the capture clock: measured here
    # around the drive (cleanup runs after the end stamp), so
    # the conversion witness can join the retained capture,
    # ledger, and tracer to this execution.
    start_ns = time.monotonic_ns()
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
        end_ns = time.monotonic_ns()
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
                              'status': 'FAIL' if failure else 'PASS',
                              'start_ns': str(start_ns),
                              'end_ns': str(end_ns)})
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
