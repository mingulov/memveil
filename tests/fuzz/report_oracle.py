# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent schema, literal-prefix and arithmetic oracle for accepted replay."""
import copy
import hashlib
import json
from pathlib import Path
import re
import runpy
import tempfile

ROOT = Path(__file__).resolve().parents[2]
V = runpy.run_path(str(ROOT / 'tools/validate-schemas'))
SCHEMA = json.loads((ROOT / 'schemas/report-v0.1.4.schema.json').read_text())


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


CAP_ORDER = ('bounce_attempts', 'mapping_lifecycle', 'copy_bytes',
             'sync_requests', 'conversion_results', 'region_state',
             'pool_stats', 'task_context')


def canon_str(value):
    return json.dumps(value, ensure_ascii=False)


def canon_u64(value):
    return '"%d"' % int(value)


QUALITY_ORDER = ('detail', 'aggregate', 'identity', 'baseline', 'terminal')


def canon_quality(quality):
    parts = []
    for channel in QUALITY_ORDER:
        entry = quality[channel]
        loss = entry.get('loss_count')
        loss = 'null' if loss is None else canon_u64(loss)
        parts.append('{"status":%s,"loss":%s}'
                     % (canon_str(entry['status']), loss))
    return '[%s]' % ','.join(parts)


def canon_source(source):
    return ('{"source_id":%s,"capability":%s,"profile_id":%s,'
            '"subject_id":%s,"platform_cell":%s,'
            '"address_namespace":%s,"phase":%s,"status":%s,'
            '"reason":%s,"window_start_ns":%s,"window_end_ns":%s,'
            '"quality":%s}'
            % (canon_str(source['source_id']),
               canon_str(source['capability']),
               canon_str(source['profile_id']),
               canon_str(source['subject_id']),
               canon_str(source['platform_cell']),
               canon_str(source['address_namespace']),
               canon_str(source['phase']),
               canon_str(source['status']),
               canon_str(source['reason']),
               canon_u64(source['window']['start_ns']),
               canon_u64(source['window']['end_ns']),
               canon_quality(source['quality'])))


def canon_sample(sample):
    counts = ','.join('[%s,%s]' % (canon_str(name), canon_u64(value))
                      for name, value in sample['counts'].items())
    return ('{"sample_id":%s,"source_id":%s,"start_time":%s,'
            '"end_time":%s,"scope":%s,"counts":[%s],"units":%s,'
            '"visited":%s,"returned":%s,"bounded":%s,'
            '"atomicity":%s,"quality":%s}'
            % (canon_str(sample['sample_id']),
               canon_str(sample['source_id']),
               canon_u64(sample['start_time']),
               canon_u64(sample['end_time']),
               canon_str(sample['scope']),
               counts,
               canon_str(sample['units']),
               canon_u64(sample['visited']),
               canon_u64(sample['returned']),
               'true' if sample['bounded'] else 'false',
               canon_str(sample['atomicity']),
               canon_quality(sample['quality'])))


def canon_fields(value, order, write=lambda key, item: canon_opt_str(item)):
    require(set(value) == {*order}, 'sealed member set')
    return '{%s}' % ','.join('"%s":%s' % (key, write(key, value[key]))
                             for key in order)


def canon_shared_range(shared):
    def write(key, item):
        if key in ('opened', 'last_return') and item is not None:
            return canon_fields(item, ('entry_ns', 'exit_ns'),
                                lambda _, time: canon_u64(time))
        if key == 'sharer' and item is not None:
            return canon_fields(item, ('function', 'module',
                                       'module_loaded_at_end', 'reason'))
        return canon_opt_str(item)
    return canon_fields(shared, ('range_id', 'pages', 'returned_pages',
                                 'failed_pages', 'opened', 'last_return',
                                 'sharer'), write)


def canon_sharing(sharing):
    def write(key, item):
        if key == 'complete':
            return 'true' if item else 'false'
        if key == 'ranges':
            return '[%s]' % ','.join(canon_shared_range(one) for one in item)
        return canon_opt_str(item)
    return canon_fields(sharing, ('complete', 'reason', 'ranges',
                                  'shared_pages', 'returned_pages',
                                  'returned_unseen_pages',
                                  'failed_unseen_pages', 'crosscheck',
                                  'crosscheck_reason', 'crosscheck_pages'),
                        write)


def canon_guest_facts(facts):
    def write(key, item):
        if key == 'options' and item is not None:
            return canon_fields(item, ('swiotlb', 'mem_encrypt', 'iommu',
                                       'kexec_load_disabled'))
        if key in ('modules', 'device_types') and item is not None:
            return '[%s]' % ','.join(canon_str(name) for name in item)
        return canon_opt_str(item)
    return canon_fields(facts, ('cpu_family', 'hypervisor', 'ram_class_gib',
                                'options', 'modules', 'device_types'), write)


JOURNAL_COUNTER_ORDER = ('entries', 'exits', 'matched_results',
                         'unmatched_exits', 'censored',
                         'operation_exhaustion', 'nesting_exhaustion',
                         'token_exhaustion', 'ring_drops',
                         'invalid_records', 'missed_callbacks')


def canon_opt_u64(value):
    return 'null' if value is None else canon_u64(value)


def canon_opt_str(value):
    return 'null' if value is None else canon_str(value)


def canon_object(object):
    boundary = object.get('expected_boundary')
    if boundary is None:
        sealed_boundary = 'null'
    else:
        sealed_boundary = ('{"boundary_type":%s,"reference":%s}'
                           % (canon_str(boundary['boundary_type']),
                              canon_str(boundary['reference'])))
    evidence = ','.join(canon_str(handle)
                        for handle in object['state_evidence'])
    uncertainty = object['uncertainty']
    return ('{"object_token":%s,"generation":%s,"object_class":%s,'
            '"namespace":%s,"origin_source":%s,"lifecycle_status":%s,'
            '"state":%s,"state_evidence":[%s],"expected_boundary":%s,'
            '"uncertainty":{"alias_unknown":%s,"reuse_unknown":%s,'
            '"loss_unknown":%s,"events_missed":%s}}'
            % (canon_str(object['object_token']),
               canon_u64(object['generation']),
               canon_str(object['object_class']),
               canon_str(object['namespace']),
               canon_str(object['origin_source']),
               canon_str(object['lifecycle_status']),
               canon_str(object['state']),
               evidence,
               sealed_boundary,
               'true' if uncertainty['alias_unknown'] else 'false',
               'true' if uncertainty['reuse_unknown'] else 'false',
               'true' if uncertainty['loss_unknown'] else 'false',
               'true' if uncertainty['events_missed'] else 'false'))


def canon_channel(channel):
    refs = ','.join(canon_str(ref) for ref in channel.get('evidence_refs', []))
    return ('{"status":%s,"loss_count":%s,"scope":%s,"reason":%s,'
            '"evidence_refs":[%s]}'
            % (canon_str(channel['status']),
               canon_opt_u64(channel.get('loss_count')),
               canon_str(channel['scope']),
               canon_str(channel['reason']),
               refs))


def canon_journal(journal):
    counters = ','.join('"%s":%s' % (name, canon_opt_u64(journal['counters'][name]))
                        for name in JOURNAL_COUNTER_ORDER)
    reasons = ','.join('"%s":%s' % (name, canon_opt_str(journal['counter_reasons'][name]))
                       for name in JOURNAL_COUNTER_ORDER)
    return ('{"profile_id":%s,"evidence_class":%s,"epoch":%s,'
            '"admission_start_ns":%s,"admission_end_ns":%s,'
            '"admission_start_reason":%s,"admission_end_reason":%s,'
            '"observation_end_ns":%s,"callers":%s,"closure":%s,'
            '"closure_evidence":%s,"counters":{%s},"counter_reasons":{%s}}'
            % (canon_str(journal['profile_id']),
               canon_str(journal['evidence_class']),
               canon_u64(journal['epoch']),
               canon_opt_u64(journal.get('admission_start_ns')),
               canon_opt_u64(journal.get('admission_end_ns')),
               canon_opt_str(journal.get('admission_start_reason')),
               canon_opt_str(journal.get('admission_end_reason')),
               canon_u64(journal['observation_end_ns']),
               'true' if journal['callers'] else 'false',
               canon_str(journal['closure']),
               canon_opt_str(journal.get('closure_evidence')),
               counters, reasons))


def canonical_commitment_v3(session):
    """Recompute the version-3 commitment bytes independently.

    Fixed key order, no whitespace, integers as quoted
    canonical decimals: finalization, terminal settlement,
    the session terminal channel, the eight capability
    profile bindings, full coverage rows, samples, and
    objects (explicit empty arrays when absent), the sharing
    and guest facts blocks (left out when absent), the mixed
    journal block (explicit null when absent), window
    bounds, the event digest, the session detail channel,
    the baseline cut (explicit null when absent), the
    session id, and the schema version the encoder wrote.
    """
    capture = session['capture']
    caps = ','.join(canon_str(session['capabilities'][name].get('profile_id'))
                    if session['capabilities'][name].get('profile_id') is not None
                    else 'null'
                    for name in CAP_ORDER)
    exposure = session.get('exposure') or {}
    sources = ','.join(canon_source(source)
                       for source in exposure.get('sources', []))
    samples = ','.join(canon_sample(sample)
                       for sample in exposure.get('baseline_samples', []))
    objects = ','.join(canon_object(object)
                       for object in exposure.get('objects', []))
    blocks = ''.join(',"%s":%s' % (name, write(exposure[name]))
                     for name, write in (('sharing', canon_sharing),
                                         ('guest_facts', canon_guest_facts))
                     if name in exposure)
    journal = session.get('journal')
    sealed_journal = 'null' if journal is None else canon_journal(journal)
    events = capture['integrity']['events_sha256'] if 'integrity' in capture else ''
    stop = session['stop']
    terminal = canon_channel(session['quality']['terminal'])
    return ('{"v":"3","finalized":%s,'
            '"stop":{"outcome":%s,"admission_closed":%s,'
            '"quiescence_observed":%s},"terminal":%s,'
            '"caps":[%s],"sources":[%s],"samples":[%s],'
            '"objects":[%s]%s,"journal":%s,'
            '"window":[%s,%s],"events":%s,"detail":%s,"baseline":%s,'
            '"session_id":%s,"schema_version":%s}'
            % ('true' if capture['finalized'] else 'false',
               canon_str(stop['outcome']),
               'true' if stop['admission_closed'] else 'false',
               'true' if stop['quiescence_observed'] else 'false',
               terminal,
               caps, sources, samples,
               objects, blocks, sealed_journal,
               canon_u64(capture['window']['start_ns']),
               canon_u64(capture['window']['end_ns']),
               canon_str(events),
               canon_channel(session['quality']['detail']),
               canon_opt_u64(capture['window'].get('baseline_start_ns')),
               canon_str(session['session_id']),
               canon_str(session['schema_version'])))


def canonical_commitment_v4(session):
    """Independently project the v4 evidence model to its ordered JSON table.

    The legacy table stays unchanged. Decimal strings are used in timestamps,
    not Python floating-point values; this oracle checks marker shape before
    serialization. It does not certify continuous source coverage.
    """
    capture = session['capture']
    boundary = session['workload_boundary']
    require(session['schema_version'] == '0.3.4' and capture['finalized'] is True
            and 'integrity' in capture, 'workload finalized v4 capture')
    require(type(session['synthetic']) is bool
            and capture['mode'] in ('live', 'synthetic')
            and session['synthetic'] == (capture['mode'] == 'synthetic'), 'workload provenance')

    label_fields = {'version': '1', 'clock': 'guest_monotonic_active', 'supplier': 'local-controller'}
    time_fields = ('readiness_ns', 'active_end_ns', 'requested_follow_up_ns')
    require(set(boundary) == set(label_fields) | set(time_fields) | {'rejected', 'receipt'},
            'workload field set')
    require(all(boundary[key] == expected for key, expected in label_fields.items()),
            'workload labels')
    require(type(boundary['rejected']) is bool, 'workload rejection flag')

    def unsigned(value):
        require(isinstance(value, str) and re.fullmatch(r'0|[1-9][0-9]{0,19}', value)
                and int(value) <= 2**64 - 1, 'workload canonical unsigned integer')
        return int(value)

    ready, active, requested = (unsigned(boundary[key]) for key in time_fields)
    floor = unsigned(capture['window']['start_ns'])
    end = unsigned(capture['window']['end_ns'])
    require(0 < ready and floor <= ready <= active < end and 0 < requested <= 300_000_000_000,
            'workload horizon')
    receipt = boundary['receipt']
    if receipt is not None:
        receipt_keys = ('completion_earliest_ns', 'completion_latest_ns', 'received_ns')
        require(not boundary['rejected'] and set(receipt) == set(receipt_keys), 'workload receipt shape')
        earliest, latest, received = (unsigned(receipt[key]) for key in receipt_keys)
        require(ready <= earliest <= latest <= received <= active, 'workload receipt interval')
        receipt = {key: receipt[key] for key in receipt_keys}

    normalized = copy.deepcopy(session)
    for channel in normalized['quality'].values():
        channel.setdefault('evidence_refs', [])
        for relation in channel.get('relations', {}).values():
            relation.setdefault('evidence_refs', [])
    for sample in normalized.get('exposure', {}).get('baseline_samples', []):
        sample['counts'] = dict(sorted(sample['counts'].items()))
    table = json.loads(canonical_commitment_v3(normalized))
    table['v'] = '4'
    filters = capture['filters']
    device = filters.get('device')
    quality = normalized['quality']

    def capability(name):
        cap = session['capabilities'][name]
        return {key: cap[key] for key in ('status', 'reason', 'hooks', 'profile_id', 'grade')
                if cap.get(key) is not None}

    def baseline_region(region):
        out = {key: region[key] for key in
               ('region_id', 'state', 'offset', 'length', 'address_space', 'provenance')}
        out['generation'] = region.get('generation', 1)
        return out

    correlation = json.loads(canon_channel(quality['correlation']))
    relations = quality['correlation']['relations']
    correlation['relations'] = {name: json.loads(canon_channel(relations[name]))
                                for name in ('mapping_release', 'copy_attribution', 'sync_attribution')}
    table.update(
        mode=capture['mode'],
        synthetic=session['synthetic'],
        end_reason=capture.get('end_reason'),
        environment=[session['environment'][key] for key in ('mode', 'detection', 'attestation')],
        version=session['product']['version'],
        filter=[device is not None or 'matched' in filters,
                device is not None or filters.get('matched', False), device or ''],
        region_state=capability('region_state'),
        conversion_results=capability('conversion_results'),
        baseline_complete=session['baseline']['complete'],
        baseline_regions=[baseline_region(region)
                          for region in session['baseline']['region_observations']],
        baseline_quality=json.loads(canon_channel(quality['baseline'])),
        aggregate_quality=json.loads(canon_channel(quality['aggregate'])),
        correlation_quality=correlation,
        workload_boundary={**label_fields, **{key: boundary[key] for key in time_fields},
                           'rejected': boundary['rejected'], 'receipt': receipt},
    )
    if 'copy_capability_binding' in capture:
        require(capture['copy_capability_binding'] == '1', 'workload unknown copy capability binding')
        table['copy_capability_binding'] = capability('copy_bytes')
    return json.dumps(table, ensure_ascii=False, separators=(',', ':'))


def commitment_status(session):
    """Independently verify the session commitment, if any."""
    sealed = session.get('capture', {}).get('commitment')
    marked = session.get('schema_version') == '0.3.4'
    require(marked == ('workload_boundary' in session)
            == (isinstance(sealed, dict) and sealed.get('version') == '4'),
            'workload commitment version')
    require(marked or 'copy_capability_binding' not in session.get('capture', {}),
            'copy capability binding requires workload v4')
    # Only a journal-only session has no commitment.
    require((sealed is None) == (session.get('schema_version') == '0.2.0'),
            'commitment presence')
    if sealed is None:
        return 'absent'
    require(sealed.get('version') in ('3', '4'), 'commitment version')
    require(sealed.get('algorithm') == 'sha256', 'commitment algorithm')
    if marked:
        canonical = canonical_commitment_v4(session)
    else:
        canonical = canonical_commitment_v3(session)
    digest = hashlib.sha256(canonical.encode('utf-8')).hexdigest()
    require(digest == sealed.get('sealed_sha256'), 'commitment digest')
    return 'verified'


def schema_check(value, rule, root=SCHEMA, where='report'):
    """Evaluate the closed vocabulary used by the shipped report schema."""
    supported = {'$schema', '$id', '$defs', '$ref', 'title', 'description', 'type',
                 'const', 'enum', 'required', 'properties', 'additionalProperties',
                 'items', 'minLength', 'maxLength', 'maxItems', 'pattern',
                 'anyOf', 'allOf', 'not', 'if', 'then', 'else'}
    require(not set(rule) - supported, 'unsupported schema keyword at ' + where)
    if '$ref' in rule:
        ref = rule['$ref']
        require(ref.startswith('#/'), 'external schema reference')
        target = root
        for key in ref[2:].split('/'):
            target = target[key.replace('~1', '/').replace('~0', '~')]
        schema_check(value, target, root, where)
    def accepts(sub):
        try:
            schema_check(value, sub, root, where)
            return True
        except ValueError:
            return False
    for sub in rule.get('allOf', []):
        schema_check(value, sub, root, where)
    if 'anyOf' in rule:
        require(any(accepts(sub) for sub in rule['anyOf']), where + ': anyOf')
    if 'not' in rule:
        require(not accepts(rule['not']), where + ': forbidden value')
    if 'if' in rule:
        branch = 'then' if accepts(rule['if']) else 'else'
        schema_check(value, rule.get(branch, {}), root, where)
    types = {'object': lambda: isinstance(value, dict), 'array': lambda: isinstance(value, list),
             'string': lambda: isinstance(value, str), 'boolean': lambda: type(value) is bool,
             'null': lambda: value is None}
    if 'type' in rule:
        wanted = rule['type'] if isinstance(rule['type'], list) else [rule['type']]
        require(any(types[t]() for t in wanted), where + ': type')
    if 'const' in rule:
        require(type(value) is type(rule['const']) and value == rule['const'], where + ': const')
    if 'enum' in rule:
        require(value in rule['enum'], where + ': enum')
    if isinstance(value, str):
        require(rule.get('minLength', 0) <= len(value) <= rule.get('maxLength', 16777216), where + ': length')
        if 'pattern' in rule:
            require(re.search(rule['pattern'], value) is not None, where + ': pattern')
    if isinstance(value, list):
        require(len(value) <= rule.get('maxItems', 16777216), where + ': items')
        for i, item in enumerate(value):
            schema_check(item, rule.get('items', {}), root, where + '[' + str(i) + ']')
    if isinstance(value, dict):
        require(set(rule.get('required', [])) <= value.keys(), where + ': required member')
        properties = rule.get('properties', {})
        for key, item in value.items():
            if key in properties:
                schema_check(item, properties[key], root, where + '.' + key)
            elif rule.get('additionalProperties') is False:
                raise ValueError(where + ': unexpected member ' + key)
            elif isinstance(rule.get('additionalProperties'), dict):
                schema_check(item, rule['additionalProperties'], root, where + '.' + key)


def source_quality(session, events_path, doc, *, checkpoint=False):
    """Check loss provenance, not report-to-report consistency.

    Nonoverlapping gap counts refine an explicitly lossless producer. With
    unknown counts, overlapping intervals, or possibly overlapping producer
    losses the total is unknown. Counter snapshots cannot establish known
    zero loss by themselves. This checks these measurement invariants without
    claiming to recompute lifecycle/region metrics or every counter status.
    """
    gaps = {'detail': [], 'aggregate': []}
    snapshots = 0
    for _, raw in V['iter_lines'](events_path):
        event = V['parse_json'](raw.decode('utf-8'), 'quality source event')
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
    require(len(out) <= 16777216, 'report exceeds document bound')
    text = out.decode('utf-8')
    V['check_depth'](text, 'report')
    doc = V['parse_json'](text, 'report')
    schema_check(doc, SCHEMA)
    final = path / 'session.json'
    checkpoint = not final.exists()
    if not checkpoint:
        session, summary = V['validate_capture'](path)
        V['compare_report_obj'](doc, session, summary)
        source_quality(session, path / 'events.ndjson', doc)
        raw = json.loads((path / 'session.json').read_text())
        require(doc['integrity'].get('commitment') == commitment_status(raw),
                'report commitment differs from session commitment')
    else:
        require(allow_partial and code == 4, 'checkpoint recovery needs partial flag and exit 4')
        metadata = V['read_json_file'](str(path / 'checkpoint.json'), 'checkpoint')
        require(metadata['capture']['finalized'] is False, 'checkpoint finalized')
        require(metadata['capture']['end_reason'] == 'checkpoint', 'checkpoint reason')
        require(V['check_u64'](metadata['capture']['checkpoint_generation'], 'generation') > 0, 'checkpoint generation')
        session = V['check_session'](metadata)
        sealed = metadata['capture']['integrity']
        extent = V['check_u64'](sealed['events_bytes'], 'extent')
        size = (path / 'events.ndjson').stat().st_size
        require(extent <= size, 'prefix exceeds event file')
        with (path / 'events.ndjson').open('rb') as source:
            prefix = source.read(extent)
        require(hashlib.sha256(prefix).hexdigest() == sealed['events_sha256'], 'checkpoint digest')
        require(doc['integrity'] == dict(status='checkpoint_prefix', verified_bytes=str(extent),
                verified_events=sealed['line_count'], unverified_bytes=str(size - extent),
                commitment=commitment_status(metadata)), 'checkpoint report integrity')
        with tempfile.NamedTemporaryFile() as stream:
            stream.write(prefix)
            stream.flush()
            summary = V['validate_stream'](session, stream.name)
            source_quality(session, stream.name, doc, checkpoint=True)
        projected = copy.deepcopy(doc)
        projected['integrity'] = dict(status='verified', verified_bytes=str(extent), verified_events=sealed['line_count'],
                                      commitment=commitment_status(metadata))
        V['compare_report_obj'](projected, session, summary)
    expected = 4 if checkpoint or strict and doc['verdict']['name'] != 'complete' else 0
    require(code == expected, 'accepted report exit disagrees with finalization/verdict')
    return doc
