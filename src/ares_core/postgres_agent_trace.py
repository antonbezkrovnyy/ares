"""Append-only safe PG trace, independent of candidate success and private K05.

Each record is a closed projection of actual F02/F04/K05/K09 facts, not a
transcript, proof, or new authority. Live raw/proposals/prose stay in memory.
After a hard crash the current F02/F04 states remain readable even if the last
memory-only decision could not be captured. Never recover by issuing a call.
"""
from .contracts import content_digest,canonical_json,load_json,validate_id
from .postgres_occurrence_queue import require,js,_KEYS
from .research_trace import (_reason,_projection,_asset_args,_asset_summary,_choice,_number,
                             _digest,_ACTIONS,_TASK_STATES,_CALL_STATES,_TOOLS,_FEEDBACK_TOOLS)
from .research_feedback import CATEGORIES,PROBLEMS,REMEDIES,EVIDENCE,STATUSES,FEEDBACK_REJECTIONS
from .decision_diagnostics import checked_public_diagnostic
from .transport_provenance import checked_public_provenance,checked_provenance
from .control_capacity import MAX_TASK_MODEL_CALLS

FORMAT='ares.pg.agent-trace/1'
# Known domain tool IDs, including newer real search/asset tools; not arbitrary
# model text. The live writer further validates the registered descriptor.
_EXTRA={'parser':{'web_search','semantic_search','component.inspect','component.search','component.read','component.draft','component.repair','component.preview','component.test','component.stage','graph.inspect','graph.search','graph.read','graph.draft','graph.repair','graph.preview','graph.test','graph.stage'},
        'normalization':set(), 'taxonomy':{p+'.'+s for p in ('module','class') for s in ('inspect','search','read','draft','repair','preview','test','stage')}}


def _put(out,key,value):
    if value is not None:out[key]=value


def _known_tool(domain,tool):
    return _choice(tool,{domain+'.'+x for x in _TOOLS[domain]|_FEEDBACK_TOOLS|_EXTRA[domain]})


def _feedback(args,data):
    out={}
    for key,allowed in (('category',CATEGORIES),('problem',PROBLEMS),('remedy',REMEDIES),('evidence',EVIDENCE)):
        value=_choice(args.get(key),allowed)
        if value is None:return None
        out[key]=value
    if type(args.get('blocking')) is not bool:return None
    out['blocking']=args['blocking']
    for key,maximum in (('feedback_slot',32),('occurrences',128)):
        _put(out,key,_number(data.get(key),maximum))
    _put(out,'status',_choice(data.get('status'),STATUSES))
    if type(data.get('created')) is bool:out['created']=data['created']
    return out


def _binding(queue,db,task_id):
    row=db.execute('SELECT * FROM p2_claim_task WHERE '+_KEYS+' AND task=%s',(*queue.key,validate_id(task_id))).fetchone()
    require(row is not None,'trace_task_binding')
    b=load_json(row['body']);require(content_digest(b)==row['digest'] and b['task_id']==task_id and b['claim_id']==row['claim_id'] and b['claim_revision']==row['claim_revision'],'trace_task_binding')
    task=queue.session.get_task(task_id);require(task['scope']==queue.scope and task['owner_domain']=='parser' and task['trigger_ref']==b['feedback_ref'],'trace_task_binding')
    return row,task


def _call_events(queue,db,task_id):
    rows=db.execute('''SELECT c.call_id,c.operation_id,c.state,c.reason,c.request,c.request_digest,c.result,
                         h.body AS handoff,h.digest AS handoff_digest
                         FROM f04_call c LEFT JOIN provider_egress_handoff h ON h.scope=c.scope AND h.call_id=c.call_id
                         WHERE c.scope=%s AND c.task_id=%s ORDER BY c.created_at,c.call_id''',(queue.key[0],task_id)).fetchall()
    result=[]
    for r in rows:
        req=load_json(r['request']);require(req['task_ref']=={'kind':'task','id':task_id,'scope':queue.scope} and req['call_id']==r['call_id'] and req['operation_id']==r['operation_id'] and r['state'] in _CALL_STATES,'trace_call_binding')
        effect=queue.session.get_effect(r['operation_id']);require(effect['task_id']==task_id and effect['request']=={'kind':'model.call','step_id':req['step_id'],'call_id':r['call_id'],'request_digest':r['request_digest']},'trace_call_binding')
        e={'kind':'call','call_id':validate_id(r['call_id']),'operation_id':validate_id(r['operation_id']),'step_id':validate_id(req['step_id']),'state':r['state'],'possible_handoff':r['handoff'] is not None}
        if e['possible_handoff']:
            h=load_json(r['handoff']);require(content_digest(h)==r['handoff_digest'] and h['scope']==queue.scope and h['source']==queue.source and h['task_id']==task_id and h['call_id']==r['call_id'] and h['operation_id']==r['operation_id'],'trace_handoff_binding')
        _put(e,'reason',_reason(r['reason'],'parser',scalable=True))
        for k,src in (('reserved_input_tokens','estimated_input_tokens'),('reserved_output_tokens','estimated_output_tokens')):_put(e,k,_number(req.get(src)))
        if r['state']=='settled' and r['result']:
            x=load_json(r['result'])
            for k in ('actual_input_tokens','actual_output_tokens','provider_ms'):_put(e,k,_number(x.get(k)))
        if r['state']=='unknown':
            x=effect;ev=x.get('evidence')
            if x['state']=='UNKNOWN' and x['task_id']==task_id and type(ev) is dict:
                p=checked_provenance(ev.get('transport_provenance'))
                if p is not None:_put(e,'transport_provenance',checked_public_provenance({k:v for k,v in p.items() if k!='stage'}))
        result.append(e)
    return result


def _task_event(task,checkpoint):
    e={'kind':'task','revision':task['revision'],'state':_choice(task['state'],_TASK_STATES|{'PAUSED'}) or 'unknown'}
    _put(e,'reason',_reason(task.get('reason_code'),task['owner_domain'],scalable=True))
    if checkpoint:
        cp=checkpoint['checkpoint'];e['checkpoint_revision']=checkpoint['revision']
        for k in ('model_calls','tool_calls'):_put(e,k,_number(cp.get(k)))
        _put(e,'issue',_reason(cp.get('issue_code'),task['owner_domain'],scalable=True))
    return e


def _decision(domain,act,material,registered):
    name=domain.descriptor.domain_id;kind=_choice(act.get('action'),_ACTIONS)
    if kind is None:return None
    e={'kind':'decision','call_id':validate_id(act['call_id']),'step_id':validate_id(act['step_id']),'action':kind}
    tool=act.get('tool_id')
    if tool is not None:
        require(tool in registered,'trace_tool_binding');tool=_known_tool(name,tool)
        if tool is not None:e['tool_id']=tool
    args=act.get('args')
    if isinstance(args,dict) and tool is not None:
        # Validated descriptor input is finite; still use the closed projection.
        checked=registered[tool].input.check(args,'schema.invalid')['data']
        e['args']=_asset_args(tool,checked,_projection(checked,args=True,scalable=True))
    _put(e,'reason',_reason(act.get('reason'),name,scalable=True))
    _put(e,'local_rejection',_choice(act.get('local_rejection'),FEEDBACK_REJECTIONS|{'neighbor.proposal_rejected'}))
    if kind=='invalid':_put(e,'diagnostic',checked_public_diagnostic(act.get('diagnostic')))
    if kind=='propose':
        # Raw proposal stays memory-only. Exact immutable result was already
        # verified by K05._history; expose counts and approved grammar only.
        row=material._row(act['call_id']);a=load_json(row['result']);rule=a.get('rule')
        if isinstance(rule,dict):
            p={'digest':content_digest(rule)}
            _put(p,'format',_choice(rule.get('format'),{'ares.parser/1.0.0','ares.normalization/1.0.0','ares.taxonomy/1.0.0','ares.taxonomy/1.1.0'}))
            _put(p,'codec',_choice(rule.get('codec'),{'ordered-kv','json-object','literal-template','csv','cef','kv-flex','grok','pipeline','xml','syslog-envelope'}))
            for k in ('captures','discriminators','fields','operations','mappings'):
                if isinstance(rule.get(k),(list,dict)):_put(p,k+'_count',_number(len(rule[k])))
            e['proposal']=p
    return e


def _tool_events(queue,task,checkpoint,actions=None,domain=None,registered=None,skip=frozenset()):
    if not checkpoint:return []
    name=task['owner_domain'];result=[]
    for row in checkpoint['checkpoint']['outcomes']:
        if row['operation_id'] in skip:continue
        tool=_known_tool(name,row['tool_id'])
        if tool is None:continue
        ledger=queue.session.get_effect(row['operation_id']);require(ledger['task_id']==task['task_id'] and ledger['evidence']['outcome']==row and ledger['state']==('CONFIRMED' if row['status']=='success' else 'REJECTED'),'trace_tool_binding')
        e={'kind':'tool','step_id':validate_id(row['step_id']),'operation_id':validate_id(row['operation_id']),'tool_id':tool,'status':row['status']}
        if row['status']=='rejected':_put(e,'reason',_reason(row.get('reason_code'),name,scalable=True))
        else:_put(e,'result_digest',_digest(row['result_ref']['content_digest']))
        act=(actions or {}).get(row['step_id'])
        if act is not None and domain is not None and tool in registered:
            desc=registered[tool];require(act['tool_id']==tool and ledger['request']['tool_ref']==desc.definition_ref and ledger['request']['args_digest']==content_digest(desc.input.check(act['args'],'schema.invalid')),'trace_tool_binding')
            e['call_id']=validate_id(act['call_id'])
            if row['status']=='success':
                data=domain.model_summary(task['task_id'],row['result_ref']);require(content_digest(desc.output.check(data,'schema.invalid'))==row['result_ref']['content_digest'],'trace_tool_binding')
                e['summary']=_asset_summary(tool,data,_projection(data,scalable=True))
                if tool==name+'.report_feedback':
                    # Only actual F03 confirmed feedback. Prose intentionally never read.
                    codes=_feedback(act['args'],data);require(codes is not None,'trace_feedback_binding');e['feedback']=codes
        result.append(e)
    return result


def _append(queue,db,row,event):
    digest=content_digest(event);k=(*queue.key,row['task'])
    prior=db.execute('SELECT body FROM p5_agent_trace WHERE scope=%s AND task=%s AND digest=%s',(queue.key[0],row['task'],digest)).fetchone()
    if prior:
        require(load_json(prior['body'])==event,'trace_integrity');return
    seq=db.execute('SELECT COALESCE(MAX(sequence),0)+1 FROM p5_agent_trace WHERE '+_KEYS+' AND task=%s',k).fetchone()[0]
    db.execute('INSERT INTO p5_agent_trace VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*queue.key,row['observation'],row['attempt'],row['task'],seq,digest,js(event)))


def capture(queue,task_id,*,domain,material,route):
    """Owner-controlled capture after a bounded actual engine step, before next call.

    F02/F04 state survives a hard crash; private memory-only summaries cannot
    be reconstructed once lost. Read side explicitly marks this partial.
    """
    queue._authorized('trace_write');registered={x.tool_id:x for x in domain.descriptor.tools}
    with queue.session._native_occurrence_atomic() as db:
        row,task=_binding(queue,db,task_id);require(domain.descriptor.domain_id==task['owner_domain'],'trace_task_binding')
        cp=queue.session.get_checkpoint(task_id);calls=_call_events(queue,db,task_id)
        actions=[]
        # Never prolong teaching material authority to collect traces; a late
        # timeout still records durable call/task state without private history.
        from .engine_types import EngineError
        try:actions=material._history({'kind':'task','id':task_id,'scope':queue.scope},route,limit=MAX_TASK_MODEL_CALLS)
        except EngineError as exc:
            if exc.code not in ('input.expired','policy.denied'):raise
        by={a['step_id']:a for a in actions};settled={c['call_id']:c for c in calls if c['state']=='settled'}
        events=[_task_event(task,cp),*calls]
        # Never reread past protected tool results just for telemetry. Retain the
        # original exact captured fact; each new step adds only new detail.
        existing=[load_json(x['body']) for x in db.execute('SELECT body FROM p5_agent_trace WHERE '+_KEYS+' AND task=%s',(*queue.key,task_id)).fetchall()]
        known_decisions={x['call_id'] for x in existing if x['kind']=='decision'}
        known_tools={x['operation_id'] for x in existing if x['kind']=='tool' and 'call_id' in x}
        for a in actions:
            if a['call_id'] in known_decisions:continue
            require(a['call_id'] in settled and settled[a['call_id']]['step_id']==a['step_id'],'trace_call_binding')
            ev=_decision(domain,a,material,registered)
            if ev is not None:events.append(ev)
        events.extend(_tool_events(queue,task,cp,by,domain,registered,skip=known_tools))
        for e in events:_append(queue,db,row,e)


def read_trace(queue,task_id,*,after=0,limit=100):
    """Owner metadata only. Never dispatch, read secrets or reopen live raw.

    Current calls/tool receipts are authoritative F02/F04 even if process died
    mid-step. Captured details remain immutable, independently paginated.
    """
    queue._authorized('trace_read');require(type(after) is int and after>=0 and type(limit) is int and 1<=limit<=500,'trace_page')
    with queue.session._native_occurrence_atomic() as db:
        row,task=_binding(queue,db,task_id);cp=queue.session.get_checkpoint(task_id);calls=_call_events(queue,db,task_id);tools=_tool_events(queue,task,cp)
        k=(*queue.key,task_id)
        rows=db.execute('SELECT sequence,digest,body FROM p5_agent_trace WHERE '+_KEYS+' AND task=%s AND sequence>%s ORDER BY sequence LIMIT %s',(*k,after,limit+1)).fetchall()
        all_meta=db.execute("SELECT body FROM p5_agent_trace WHERE "+_KEYS+" AND task=%s ORDER BY sequence",k).fetchall()
        meta=[load_json(x['body']) for x in all_meta];decisions={x['call_id'] for x in meta if x['kind']=='decision'};witness={x['operation_id'] for x in meta if x['kind']=='tool' and 'call_id' in x}
        events=[]
        for r in rows[:limit]:
            b=load_json(r['body']);require(content_digest(b)==r['digest'],'trace_integrity');events.append({'sequence':r['sequence'],**b})
        partial=any(c['state']=='settled' and c['call_id'] not in decisions for c in calls) or any(t['operation_id'] not in witness for t in tools)
        return {'format':FORMAT,'task_id':task_id,'observation':row['observation'],'attempt':row['attempt'],'domain':task['owner_domain'],
                'state':task['state'],'reason':_reason(task.get('reason_code'),task['owner_domain'],scalable=True),
                'events':events,'current_calls':calls,'current_tools':tools,'partial':partial,'more':len(rows)>limit,
                'next_after':events[-1]['sequence'] if events else after,'raw_trace_persisted':False}
