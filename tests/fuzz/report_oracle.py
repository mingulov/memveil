# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent schema, literal-prefix and arithmetic oracle for accepted replay."""
import copy
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import recording
from support.recording import require


ANY, SORTED = object(), object()
SPAN = {'start_ns': ANY, 'end_ns': ANY}
LOSS = {'status': ANY, 'loss_count': ANY}
LOSSES = dict.fromkeys(('detail', 'aggregate', 'identity', 'baseline', 'terminal'), LOSS)
CHANNEL = dict.fromkeys(('status', 'loss_count', 'scope', 'reason', 'evidence_refs'), ANY)
CAPABILITY = dict.fromkeys(('status', 'reason', 'hooks'), ANY)
CALL = {'entry_ns': ANY, 'exit_ns': ANY}
KINDS = ('bounce_attempt', 'map_result', 'unmap', 'copy', 'sync_request',
         'pool_sample', 'gap', 'counter_snapshot', 'exposure_fact')

# The members of session.json in the order in which a recorder writes them.
WRITTEN = {
    'schema_version': ANY, 'session_id': ANY, 'boot_id': ANY, 'synthetic': ANY,
    'product': {'name': ANY, 'version': ANY},
    'recorded_at': ANY,
    'sources': [{'name': ANY, 'requested': ANY, 'ran': ANY}],
    'environment': {'mode': ANY, 'detection': ANY, 'evidence': [
        {'type': ANY, 'source': ANY, 'interpretation': ANY}]},
    'capture': {
        'window': {**SPAN, 'baseline_start_ns': ANY},
        'filters': {'device': ANY, 'matched': ANY},
        'finalized': ANY, 'requested_duration_ns': ANY, 'end_reason': ANY,
        'checkpoint_generation': ANY,
        'integrity': {
            'events_bytes': ANY, 'line_count': ANY, 'first_seq': ANY,
            'last_seq': ANY, 'events_sha256': ANY,
            'kinds': dict.fromkeys(KINDS, ANY)}},
    'workload_boundary': {
        'readiness_ns': ANY, 'active_end_ns': ANY, 'requested_follow_up_ns': ANY,
        'rejected': ANY, 'receipt': {
            'completion_earliest_ns': ANY, 'completion_latest_ns': ANY,
            'received_ns': ANY}},
    'device_catalog': {'devices': [{'device_id': ANY, 'name': ANY}]},
    'capabilities': dict.fromkeys(('attempt-trace', 'mapping-lifecycle', 'copy-actual',
                                   'copy-actual.sync-requests', 'pool-stats'), CAPABILITY),
    'quality': {
        'detail': CHANNEL, 'aggregate': CHANNEL,
        'correlation': {**CHANNEL, 'relations': dict.fromkeys((
            'mapping_release', 'copy_attribution', 'sync_attribution'), CHANNEL)},
        'terminal': CHANNEL},
    'stop': dict.fromkeys((
        'checkpoint_failures', 'outcome', 'reason', 'budget_ms', 'elapsed_ms',
        'admission_closed', 'quiescence_observed', 'drained_records',
        'drain_completed', 'busy_at_drain', 'counters_valid', 'open_mappings'), ANY),
    'verdict': {'name': ANY, 'loss_ratio_bps': ANY, 'delivered': ANY},
    'exposure': {
        'sources': [{
            'source_id': ANY, 'capability': ANY, 'subject_id': ANY,
            'platform_cell': ANY, 'address_namespace': ANY, 'phase': ANY,
            'status': ANY, 'reason': ANY, 'window': SPAN, 'quality': LOSSES}],
        'objects': [{
            'object_token': ANY, 'generation': ANY, 'object_class': ANY,
            'origin_source': ANY, 'lifecycle_status': ANY, 'state': ANY,
            'state_evidence': ANY,
            'uncertainty': {'loss_unknown': ANY, 'events_missed': ANY}}],
        'baseline_samples': [{
            'sample_id': ANY, 'source_id': ANY, 'start_time': ANY, 'end_time': ANY,
            'scope': ANY, 'counts': SORTED, 'units': ANY, 'visited': ANY,
            'returned': ANY, 'bounded': ANY, 'quality': LOSSES}],
        'sharing': {
            'complete': ANY, 'reason': ANY, 'ranges': [{
                'range_id': ANY, 'pages': ANY, 'returned_pages': ANY,
                'failed_pages': ANY, 'opened': CALL, 'last_return': CALL,
                'sharer': dict.fromkeys(('function', 'module',
                                         'module_loaded_at_end', 'reason'), ANY)}],
            'shared_pages': ANY, 'returned_pages': ANY, 'returned_unseen_pages': ANY,
            'failed_unseen_pages': ANY, 'crosscheck': ANY, 'crosscheck_reason': ANY,
            'crosscheck_pages': ANY},
        'guest_facts': {
            'cpu_family': ANY, 'hypervisor': ANY, 'ram_class_gib': ANY,
            'options': dict.fromkeys(('swiotlb', 'mem_encrypt', 'iommu',
                                      'kexec_load_disabled'), ANY),
            'modules': ANY, 'device_types': ANY, 'consoles': ANY, 'crash_dump': ANY}},
}


def in_order(value, shape, where='session'):
    if value is None or shape is ANY:
        return value
    if shape is SORTED:
        return dict(sorted(value.items()))
    if isinstance(shape, list):
        return [in_order(one, shape[0], where + '[]') for one in value]
    unknown = set(value) - set(shape)
    require(not unknown, 'commitment order of %s %s' % (where, sorted(unknown)))
    return {key: in_order(value[key], shape[key], where + '.' + key)
            for key in shape if key in value}


def as_written(session):
    """The bytes of session.json as a recorder writes them, without the commitment.

    One line in a fixed order. What an authored file may leave out is there:
    empty evidence_refs, a source flag that is false. A filter of null is left out.
    """
    session = copy.deepcopy(session)
    session['capture'].pop('commitment', None)
    for source in session['sources']:
        source.setdefault('requested', False)
        source.setdefault('ran', False)
    quality = session['quality']
    for channel in (*quality.values(), *quality['correlation']['relations'].values()):
        channel.setdefault('evidence_refs', [])
    filters = session['capture']['filters']
    if filters.get('device') is not None:
        filters.pop('matched', None)
    else:
        filters.pop('device', None)
    return json.dumps(in_order(session, WRITTEN), ensure_ascii=False,
                      separators=(',', ':')).encode()


def workload_order(session):
    """The marks of a workload are in order and inside the window."""
    boundary = session.get('workload_boundary')
    if boundary is None:
        return
    window = session['capture']['window']
    require(session['capture']['finalized'], 'workload of an open recording')
    ready, active, asked = (int(boundary[key]) for key in (
        'readiness_ns', 'active_end_ns', 'requested_follow_up_ns'))
    require(0 < ready and int(window['start_ns']) <= ready <= active < int(window['end_ns'])
            and 0 < asked <= 300_000_000_000, 'workload horizon')
    receipt = boundary['receipt']
    if receipt is not None:
        first, last, received = (int(receipt[key]) for key in (
            'completion_earliest_ns', 'completion_latest_ns', 'received_ns'))
        require(not boundary['rejected'] and ready <= first <= last <= received <= active,
                'workload receipt')


def commitment_status(session):
    """The commitment is the SHA-256 of everything else in the session."""
    sealed = session['capture'].get('commitment')
    require(sealed is not None, 'commitment presence')
    require(hashlib.sha256(as_written(session)).hexdigest() == sealed,
            'commitment digest')
    return 'verified'


def source_quality(session, raw, doc, *, checkpoint=False):
    """Check loss provenance, not report-to-report consistency.

    Nonoverlapping gap counts refine an explicitly lossless producer. With
    unknown counts, overlapping intervals, or possibly overlapping producer
    losses the total is unknown. Counter snapshots cannot establish known
    zero loss by themselves. This checks these measurement invariants without
    claiming to recompute lifecycle/region metrics or every counter status.
    """
    gaps = {'detail': [], 'aggregate': []}
    snapshots = 0
    for line in raw.splitlines():
        event = json.loads(line)
        if event['kind'] == 'counter_snapshot':
            snapshots += 1
        elif event['kind'] == 'gap' and event['data']['channel'] in gaps:
            gaps[event['data']['channel']].append(event['data'])
    for name, observed in gaps.items():
        producer = session['quality'][name]
        expected = producer['loss_count']
        if observed:
            intervals = sorted((int(g['window_start_ns']), int(g['window_end_ns'])) for g in observed)
            disjoint = all(max(a[0], b[0]) >= min(a[1], b[1])
                           for i, a in enumerate(intervals) for b in intervals[i + 1:])
            known = all(g['lost_count'] is not None for g in observed)
            total = sum(int(g['lost_count']) for g in observed) if known else 0
            expected = (str(total) if producer['status'] == 'complete_for_scope'
                        and expected == '0' and known and disjoint and total <= 2**64 - 1 else None)
            require(doc['quality'][name]['status'] == 'partial', name + ': observed gap must remain partial')
        if checkpoint and name == 'detail':
            # The selected prefix is verified, but the observation window is open.
            expected = None
        require(doc['quality'][name]['loss_count'] == expected,
                name + ': loss count differs from source evidence')
    if not snapshots and not gaps['aggregate']:
        status = session['quality']['aggregate']['status']
        if status == 'complete_for_scope' and checkpoint:
            status = 'partial'
        require(doc['quality']['aggregate']['status'] == status,
                'aggregate: no snapshots justify changing producer coverage')


def accepted_report(path, out, code, *, strict=False, allow_partial=False):
    path = Path(path)
    require(len(out) <= recording.MAX_FILE, 'report exceeds document bound')
    doc = recording.parse(out)
    checkpoint = not (path / 'session.json').exists()
    if not checkpoint:
        session, counts = recording.read_capture(path)
        workload_order(session)
        recording.compare(doc, session, counts)
        source_quality(session, (path / 'events.ndjson').read_bytes(), doc)
        require(doc['integrity']['commitment'] == commitment_status(session),
                'report commitment differs from session commitment')
    else:
        require(allow_partial and code == 4, 'checkpoint recovery needs partial flag and exit 4')
        session = recording.parse((path / 'checkpoint.json').read_bytes())
        recording.valid('session', session)
        capture = session['capture']
        require(capture['finalized'] is False, 'checkpoint finalized')
        require(capture['end_reason'] == 'in_progress', 'checkpoint reason')
        require(int(capture['checkpoint_generation']) > 0, 'checkpoint generation')
        sealed = capture['integrity']
        extent = int(sealed['events_bytes'])
        raw = (path / 'events.ndjson').read_bytes()
        require(extent <= len(raw), 'prefix exceeds event file')
        require(doc['integrity'] == dict(status='checkpoint_prefix', verified_bytes=str(extent),
                verified_events=sealed['line_count'], unverified_bytes=str(len(raw) - extent),
                commitment=commitment_status(session)), 'checkpoint report integrity')
        counts = recording.recount(session, raw[:extent])
        source_quality(session, raw[:extent], doc, checkpoint=True)
        projected = copy.deepcopy(doc)
        projected['integrity'] = dict(status='verified', verified_bytes=str(extent),
                                      verified_events=sealed['line_count'], commitment='verified')
        recording.compare(projected, session, counts)
    expected = 4 if checkpoint or strict and doc['verdict']['name'] != 'complete' else 0
    require(code == expected, 'accepted report exit disagrees with finalization/verdict')
    return doc
