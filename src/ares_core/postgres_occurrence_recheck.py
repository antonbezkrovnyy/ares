"""Exact current native lexical recheck of each queued occurrence, never release."""
from .contracts import content_digest,load_json
from .domains.rules import ref
from .f07_pilot import RustRuntime
from .postgres_control_binding import verify_binding
from .postgres_live_material import _read_material
from .postgres_occurrence_queue import require,js,_KEYS
from .postgres_overlay_registry import active_overlay
from .stand_live_lexical import _rows,lexical_proof
from .state import StateError

FORMAT='ares.pg.occurrence-recheck/1'

def _unstarted(db,q,claim):
    k=(*q.key,claim['observation'],claim['attempt'])
    return (db.execute('SELECT 1 FROM p2_claim_task WHERE '+_KEYS+' AND observation=%s AND attempt=%s',k).fetchone() is None
            and db.execute("SELECT 1 FROM k06_work WHERE scope=%s AND feedback=%s AND domain='parser'",(q.key[0],claim['feedback_id'])).fetchone() is None)

def _receipt(db,q,claim):
    r=db.execute('SELECT body,digest FROM p5_occurrence_recheck WHERE '+_KEYS+' AND observation=%s AND attempt=%s',(*q.key,claim['observation'],claim['attempt'])).fetchone()
    if r is None:return None
    b=load_json(r['body'])
    require(content_digest(b)==r['digest'] and b['claim_id']==claim['claim_id'],'recheck_integrity')
    return b

def _terminal(db,q,claim,state,reason,overlay=None,parser=None,manifest=None,proof=None,native_outcome=None):
    old=_receipt(db,q,claim)
    if old:return old
    row=db.execute('SELECT * FROM p1_job WHERE '+_KEYS+' AND observation=%s AND attempt=%s FOR UPDATE',(*q.key,claim['observation'],claim['attempt'])).fetchone()
    require(row is not None and q._job(row)==claim and claim['state'] in ('claimed','needs_reconcile') and _unstarted(db,q,claim),'recheck_conflict')
    require(native_outcome in (None,'unique_match','ambiguous_parser','parser_error'),'recheck_native_outcome')
    b={'format':FORMAT,'scope':q.scope,'stream':q.stream,'source':q.source,'operator_id':q.operator,
       'observation':claim['observation'],'attempt':claim['attempt'],'claim_id':claim['claim_id'],
       'claim_revision':claim['revision'],'manifest_digest':claim['manifest_digest'],'feedback_id':claim['feedback_id'],
       'state':state,'reason':reason,'overlay_generation':overlay['generation'] if overlay else None,
       'overlay_id':overlay['pin']['overlay_id'] if overlay else None,'overlay_digest':content_digest(overlay) if overlay else None,
       'parser':parser,'input_digest':manifest['input_digest'] if manifest else None,
       'proof_digest':content_digest(proof) if proof else None,'proof':proof,'native_outcome':native_outcome,'capture_semantics_verified':False,
       'independent_semantic_evidence':False,'normalization_authority':False,'provider_handoffs':0}
    db.execute('INSERT INTO p5_occurrence_recheck VALUES (%s,%s,%s,%s,%s,%s,%s,%s)',(*q.key,claim['observation'],claim['attempt'],js(b),content_digest(b)))
    q._update(db,claim,state=state,reason=reason)
    return b

def finish_unstarted(q,claim,reason,*,authorize):
    q._authorized('recheck');require(authorize is True,'approval')
    with q.session._native_occurrence_atomic() as db:
        q._cfg(db)
        return _terminal(db,q,claim,'expired' if q._now()>=claim['expires'] else 'blocked',reason)

def release_unstarted(q,*,authorize):
    """Bounded cleanup only for ended claims with demonstrably no task."""
    q._authorized('recheck');require(authorize is True,'approval')
    with q.session._native_occurrence_atomic() as db:
        q._cfg(db)
        rows=db.execute("SELECT j.* FROM p1_job j WHERE "+' AND '.join('j.'+x for x in _KEYS.split(' AND '))+" AND j.state='needs_reconcile' AND NOT EXISTS(SELECT 1 FROM p2_claim_task t WHERE (t.scope,t.stream,t.source,t.operator_id,t.observation,t.attempt)=(j.scope,j.stream,j.source,j.operator_id,j.observation,j.attempt)) ORDER BY j.first_seq LIMIT 128",q.key).fetchall()
        count=0
        for row in rows:
            claim=q._job(row)
            if _unstarted(db,q,claim):
                _terminal(db,q,claim,'expired' if q._now()>=claim['expires'] else 'blocked','unstarted_reconciled');count+=1
        return count

def recheck(root,store,claim,*,runtime=None,authorize):
    require(authorize is True,'approval')
    _,_,q=verify_binding(root,store);q._authorized('recheck')
    with q.session._native_occurrence_atomic() as db:
        q._cfg(db)
        old=_receipt(db,q,claim)
        if old:return old
        require(_unstarted(db,q,claim),'recheck_conflict')
    for _ in range(2):
        overlay=active_overlay(q)
        if overlay is None:return {'state':'continue'}
        try:
            _,_,manifest,_,raw,rules,prior,binary=_read_material(root,store,claim,runtime=runtime,require_unknown=False)
        except StateError as exc:
            if exc.code in ('occurrence.material_unavailable','occurrence.material_changed','occurrence.claim_stale','occurrence.inactive'):
                return finish_unstarted(q,claim,exc.code,authorize=True)
            raise
        if content_digest(rules)!=content_digest(overlay['rules']):continue
        peers=rules['parsers']
        result=_rows(RustRuntime(binary,isolated_environment=True),peers,q.scope,q.source,[raw])[0]
        if result['outcome']=='unknown_format':return {'state':'continue'}
        candidate=next((x for x in peers if ref(x)==result.get('parser')),None)
        provisional=any(x['parser']==result.get('parser') for x in overlay['provisional_rules'])
        proof=None;parser=None;state='blocked';reason='native_recheck_ambiguous_or_unproven'
        if candidate is not None and provisional and result['outcome']=='unique_match':
            proof=lexical_proof(binary,q.scope,q.source,candidate,[x for x in peers if ref(x)!=ref(candidate)],[raw],prior)
            if proof['provisional_eligible']:
                parser=ref(candidate);state='reused_lexical';reason='native_current_provisional_match'
        # Source bytes and current ownership are checked again before the short CAS.
        try:
            _read_material(root,store,claim,runtime=binary,require_unknown=False)
        except StateError as exc:
            if exc.code in ('occurrence.material_unavailable','occurrence.material_changed','occurrence.claim_stale','occurrence.inactive'):
                return finish_unstarted(q,claim,exc.code,authorize=True)
            raise
        with q.session._native_occurrence_atomic() as db:
            cfg,row=q._cfg(db)
            head=db.execute('SELECT generation,overlay_id,digest FROM p3_overlay_head WHERE '+_KEYS+' FOR UPDATE',q.key).fetchone()
            if head is None or tuple(head)!=(overlay['generation'],overlay['pin']['overlay_id'],content_digest(overlay)):continue
            if row['revoked'] or q._now()>=min(cfg['expires'],claim['expires'],claim['lease_until']):
                return _terminal(db,q,claim,'expired' if q._now()>=claim['expires'] else 'blocked','recheck_deadline')
            return _terminal(db,q,claim,state,reason,overlay,parser,manifest,proof,result['outcome'])
    require(False,'overlay_changed')
