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


def canonical_commitment(session):
    """Recompute the version-2 commitment bytes independently.

    Fixed key order, no whitespace, integers as quoted
    canonical decimals: finalization, terminal settlement,
    the eight capability profile bindings, full coverage
    rows and samples (explicit empty arrays when absent),
    window bounds, and the v1 event digest.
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
    events = capture['integrity']['events_sha256'] if 'integrity' in capture else ''
    stop = session['stop']
    return ('{"v":"2","finalized":%s,'
            '"stop":{"outcome":%s,"admission_closed":%s,'
            '"quiescence_observed":%s},'
            '"caps":[%s],"sources":[%s],"samples":[%s],'
            '"window":[%s,%s],"events":%s}'
            % ('true' if capture['finalized'] else 'false',
               canon_str(stop['outcome']),
               'true' if stop['admission_closed'] else 'false',
               'true' if stop['quiescence_observed'] else 'false',
               caps, sources, samples,
               canon_u64(capture['window']['start_ns']),
               canon_u64(capture['window']['end_ns']),
               canon_str(events)))


def commitment_status(session):
    """Independently verify the session commitment, if any."""
    if 'commitment' not in session.get('capture', {}):
        return 'absent'
    sealed = session['capture']['commitment']
    require(sealed.get('version') == '2', 'commitment version')
    require(sealed.get('algorithm') == 'sha256', 'commitment algorithm')
    digest = hashlib.sha256(
        canonical_commitment(session).encode('utf-8')).hexdigest()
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
        if status == 'complete_for_scope' and (checkpoint or session['integrity'] is None):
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
