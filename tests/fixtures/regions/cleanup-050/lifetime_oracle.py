# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent, tiny per-page state-episode oracle for inert model controls.

Not a capture verifier; it does not qualify sources or imply real sharing.
"""
PAGE = 4096


def summarize(model):
    start = int(model['session']['capture']['window']['start_ns'])
    horizon = model['context']['horizon_ns']
    states = [None] * 3
    for span in model['session']['baseline']['region_observations']:
        a, n = int(span['offset']), int(span['length'])
        if a % PAGE or n % PAGE or a+n > 3*PAGE:
            raise ValueError('unsupported span')
        for i in range(a//PAGE, (a+n)//PAGE):
            if states[i] is not None:
                raise ValueError('overlap')
            states[i] = span['state']
    if None in states:
        raise ValueError('missing baseline')
    inherited = [s == 'shared' for s in states]
    acquired_at = [None]*3
    seen_acquired = [False]*3
    repeated = set()
    durations = []
    inherited_byte_ns = acquired_byte_ns = 0
    cursor = start
    for row in sorted(model['events'], key=lambda x:int(x['ts_ns'])):
        t = int(row['ts_ns'])
        if t <= cursor or t > horizon or row['kind'] != 'transition_result' or not row['data']['success']:
            raise ValueError('unknown, failed, tied, or out-of-range event')
        inherited_byte_ns += sum(inherited)*PAGE*(t-cursor)
        acquired_byte_ns += sum(x is not None for x in acquired_at)*PAGE*(t-cursor)
        cursor = t
        d = row['data']; a, n = int(d['offset']), int(d['length'])
        if a % PAGE or n % PAGE or a+n > 3*PAGE:
            raise ValueError('unsupported span')
        for i in range(a//PAGE, (a+n)//PAGE):
            new = d['requested_state']
            if new == states[i]:
                continue
            if new == 'shared':
                if seen_acquired[i]: repeated.add(i)
                seen_acquired[i] = True
                acquired_at[i] = t
            elif new == 'private':
                inherited[i] = False
                if acquired_at[i] is not None:
                    durations.append(t-acquired_at[i]); acquired_at[i] = None
            else:
                raise ValueError('unknown state')
            states[i] = new
    inherited_byte_ns += sum(inherited)*PAGE*(horizon-cursor)
    acquired_byte_ns += sum(x is not None for x in acquired_at)*PAGE*(horizon-cursor)
    durations.sort()
    # Each entry here is exactly one equal-sized page episode. Byte-weighted
    # nearest-rank percentiles reduce to ordinary nearest-rank on this list.
    def quantile(p):
        return durations[(p*len(durations)+99)//100 - 1] if durations else None
    open_elapsed = sorted(horizon-t for t in acquired_at if t is not None)
    return {'inherited_byte_ns':inherited_byte_ns, 'acquired_byte_ns':acquired_byte_ns,
            'total_byte_ns':inherited_byte_ns+acquired_byte_ns,
            'completed_ns':durations, 'p50_ns':quantile(50), 'p95_ns':quantile(95),
            'max_ns':max(durations) if durations else None,
            'open_bytes':len(open_elapsed)*PAGE, 'open_elapsed_lower_ns':open_elapsed,
            'repeated_unique_bytes':len(repeated)*PAGE}
