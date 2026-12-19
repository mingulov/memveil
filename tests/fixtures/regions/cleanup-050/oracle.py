# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic page-list oracle. Model context is NOT committed native evidence.

This deliberately independent model uses three individual 4 KiB pages, not
MemVeil's interval reducer. It is not a production analyzer or a verifier.
The paired legacy 0.1.1 fixture remains synthetic and integrity-unverified.
"""
from copy import deepcopy
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE.parent / 'region-union'
START = 1_000_000_000
MS = 1_000_000
PAGE = 4096


def experiment(name):
    if name not in {'fast','slow','gap','pending','failure','uncertain'}:
        raise ValueError('unsupported synthetic case')
    session = json.loads((FIXTURE / 'session.json').read_text())
    session['session_id'] = 'synthetic-cleanup-' + name
    session['capture']['window'] = {'start_ns':str(START),'end_ns':str(START+80*MS+1)}
    session['baseline']['region_observations'] = [
        {'region_id':'r1','state':state,'offset':str(offset),'length':str(length),
         'address_space':'guest_physical','provenance':'synthetic-cleanup-050'}
        for state,offset,length in [('shared',0,PAGE),('private',PAGE,2*PAGE)]
    ]
    template = json.loads((FIXTURE / 'events.ndjson').read_text().splitlines()[1])
    rows = []
    def transition(ms, state, offset, length, success=True):
        row=deepcopy(template)
        row.update(session_id=session['session_id'], ts_ns=str(START+ms*MS))
        row['data'].update(requested_state=state, offset=str(offset), length=str(length),
                           success=success, return_code=0 if success else -5)
        rows.append(row)
    transition(2,'shared',PAGE,2*PAGE)
    transition(8,'private',PAGE,PAGE)
    if name in ('fast','slow','failure','uncertain'):
        transition({'fast':12,'slow':60,'failure':12,'uncertain':20}[name],
                   'private',2*PAGE,PAGE,name!='failure')
    if name=='gap':
        row=deepcopy(template)
        row.update(session_id=session['session_id'],ts_ns=str(START+11*MS),kind='gap')
        row['data']={'channel':'detail','lost_count':'1','reason':'synthetic gap',
                     'window_start_ns':str(START+11*MS),'window_end_ns':str(START+12*MS)}
        rows.append(row)
        session['quality']['detail'].update(status='partial',loss_count='1',reason='Synthetic detail gap')
    for i, row in enumerate(rows,1): row['seq']=str(i)
    # This sidecar describes hypothetical model inputs only. It is NOT a
    # marker authenticated by the legacy session's integrity contract.
    return {'session':session,'events':rows,'context':{'synthetic':True,
        'marker_bound':True, 'work_end_ns':START+10*MS,'horizon_ns':START+80*MS,
        'deadline_ns':10*MS,'completion_bounds_ns': [START+9*MS,START+11*MS] if name=='uncertain' else [START+10*MS,START+10*MS]}}


def signed_delay(completion, restoration):
    c1,c2=completion; r1,r2=restoration
    if c1>c2 or r1>r2: raise ValueError('invalid bounds')
    return [r1-c2,r2-c1]


def characterize(case):
    session,rows,c=case['session'],case['events'],case['context']
    if not session['synthetic'] or not c['synthetic']:
        raise ValueError('model accepts explicitly synthetic inputs only')
    if session['baseline']['complete'] is not True: raise ValueError('baseline required for this model')
    # Byte per page, independent from the product's range union implementation.
    pages=['unknown']*3
    for o in session['baseline']['region_observations']:
        if o['region_id']!='r1' or o['address_space']!='guest_physical': raise ValueError('unexpected lineage')
        a,b=int(o['offset']),int(o['offset'])+int(o['length'])
        if a%PAGE or b%PAGE or b>3*PAGE: raise ValueError('out-of-model span')
        for i in range(a//PAGE,b//PAGE): pages[i]=o['state']
    peak=sum(p=='shared' for p in pages)*PAGE
    requests=bytes_requested=0; last_restore=None; failure=None; gap=False
    # Explicit model-only event-time order after sequence validation; this is
    # not a sealed-input verifier and must never repair an invalid capture.
    if [row.get('seq') for row in rows] != [str(i) for i in range(1,len(rows)+1)]:
        raise ValueError('invalid model arrival sequence')
    ordered=sorted(rows,key=lambda row:int(row['ts_ns']))
    previous_ts=None
    for row in ordered:
        ts=int(row['ts_ns']); data=row['data']
        if previous_ts is not None and ts<=previous_ts:
            raise ValueError('ambiguous tied model event time')
        previous_ts=ts
        if row['kind']=='gap': gap=True; continue
        if row['kind']!='transition_result': continue
        requests+=1; bytes_requested+=int(data['length'])
        a=int(data['offset']); b=a+int(data['length'])
        if a%PAGE or b%PAGE or b>3*PAGE: raise ValueError('out-of-model transition')
        if data['region_id']!='r1' or data['address_space']!='guest_physical' or data['resolution']!='resolved': raise ValueError('unresolved')
        state=data['requested_state'] if data['success'] else 'unknown'
        if not data['success']: failure=data['return_code']
        for i in range(a//PAGE,b//PAGE): pages[i]=state
        if a==2*PAGE and b==3*PAGE and state=='private': last_restore=ts
        peak=max(peak,sum(p=='shared' for p in pages)*PAGE)
    shared=pages.count('shared')*PAGE; private=pages.count('private')*PAGE
    unknown=pages.count('unknown')*PAGE
    if gap: shared=private=unknown=peak=None
    elif failure is not None: peak=None
    delay=None; done=False; byte_ms=None
    if not gap and failure is None and c['marker_bound']:
        if last_restore is not None:
            delay=signed_delay(c['completion_bounds_ns'], (last_restore,last_restore)); done=True
            if delay[0]==delay[1]: byte_ms=4*(delay[0]//MS)
        elif pages[2]=='shared': delay=[c['horizon_ns']-c['work_end_ns'],None]
    decision='inconclusive'
    if delay is not None:
        if delay[1] is not None and delay[1]<=c['deadline_ns']: decision='pass'
        elif delay[0]>c['deadline_ns']: decision='violation'
    return {'shared_bytes':shared,'private_bytes':private,'unknown_bytes':unknown,'peak_shared_bytes':peak,
        'requests':requests,'request_bytes':bytes_requested,'delay_ns':delay,
        'completed':done,'failure_code':failure,'byte_ms':byte_ms,'decision':decision}
