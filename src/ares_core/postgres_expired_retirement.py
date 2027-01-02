"""PG-authorized expired F07 failure retirement. No RAW reads, writes or provider.

The local consumer may remove only exact metadata after existing TTL expiry,
with a committed PG disposition and no remaining active/uncertain raw work.
The immutable PG grant survives local retirement and file/restart interruption.
"""
import os
from pathlib import Path
from uuid import uuid4

from .contracts import canonical_json,content_digest,load_json
from .postgres_control_binding import verify_binding
from .postgres_occurrence_queue import require,js,_KEYS
from .postgres_occurrence_recheck import _unstarted
from .postgres_f07_bridge import page
from .runtime_stand import CONFIG,_read_json,_decode_config,_owned_file,_private_dir
from .runtime_pg_expired_retirement import POLICY,GRANT,BATCH,POLICY_FILE,GRANT_FILE,MAX_BATCH,validate_policy,validate_batch


def _policy(db,q):
    r=db.execute('SELECT body,digest,scan_after FROM p8_retirement_policy WHERE '+_KEYS,q.key).fetchone()
    if r is None:return None
    wire={'body':load_json(r['body']),'digest':r['digest']}
    p=validate_policy(wire)
    require((p['scope'],p['stream'],p['source'],p['operator_id'])==(q.scope,q.stream,q.source,q.operator),'retirement_policy_binding')
    return wire,r['scan_after']


def _write(root,name,wire,*,immutable=False):
    path=root/name
    if os.path.lexists(path):
        old=_read_json(path,1024*1024,private=True)
        if old==wire:return
        require(not immutable,'retirement_policy_conflict')
        validate_batch(old)
        require(old['body']['policy_digest']==wire['body']['policy_digest'] and old['body']['watermark']<=wire['body']['watermark'],'retirement_export_conflict')
    tmp=root/('.pg-retirement-'+str(uuid4())+'.tmp')
    fd=_owned_file(tmp,create=True)
    try:
        with os.fdopen(fd,'wb') as f:f.write(canonical_json(wire));f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)
    require(_read_json(path,1024*1024,private=True)==wire,'retirement_export_readback')


def approve_retirement(root,store,*,authorize):
    require(authorize is True,'retirement_approval')
    root=_private_dir(Path(root).absolute());marker,_,q=verify_binding(root,store);q._authorized('retirement_approve')
    _,_,_,capacity,_=_decode_config(_read_json(root/CONFIG,32*1024,private=True))
    b={'format':POLICY,'scope':q.scope,'stream':q.stream,'source':q.source,'operator_id':q.operator,
       'binding_digest':content_digest(marker),'origin_policy_digest':marker['origin_policy_digest'],
       'expires_at_epoch':marker['expires_at_epoch'],'max_batch':min(MAX_BATCH,capacity.max_batch),
       'expired_raw_only':True,'preserve_official_unknown':True,'retain_pg_facts':True,'approved':True}
    wire={'body':b,'digest':content_digest(b)};validate_policy(wire)
    with q.session._native_occurrence_atomic() as db:
        cfg,row=q._cfg(db);q._active(cfg,row)
        old=_policy(db,q)
        if old:require(old[0]==wire,'retirement_policy_conflict')
        else:db.execute('INSERT INTO p8_retirement_policy VALUES (%s,%s,%s,%s,%s,%s,0)',(*q.key,js(b),wire['digest']))
    _write(root,POLICY_FILE,wire,immutable=True)
    return {'configured':True,'policy_digest':wire['digest'],'official_unknown_preserved':True}


def _settled(db,q,task):
    t=q.session.get_task(task)
    if t['state'] not in ('SUCCEEDED','WAIT_INPUT','BLOCKED','FAILED','CANCELLED','REJECTED'):return False
    if q.session.list_pending_effects(task):return False
    return db.execute("SELECT 1 FROM f04_call WHERE scope=%s AND task_id=%s AND state NOT IN ('settled','released') LIMIT 1",(q.key[0],task)).fetchone() is None


def _derived_safe(db,q,oid,at):
    # A reviewer may use this exact later observation. No new execution can be
    # admitted once its request expires; an already started/unknown effect is
    # never cleared by the retirement publisher.
    requests=db.execute('SELECT proposer_task,expires,reviewer_task FROM p4_review_request WHERE '+_KEYS+' AND observation=%s AND attempt=1',(*q.key,oid)).fetchall()
    for r in requests:
        if r['expires']>at:return False
        for request_table,execution_table,task_col in (
            ('p4_review_request','p4_review_execution','reviewer_task'),
            ('p5_norm_draft_request','p5_norm_draft_execution','draft_task'),
            ('p6_tax_draft_request','p6_tax_draft_execution','draft_task')):
            req=db.execute('SELECT expires,'+task_col+' FROM '+request_table+' WHERE '+_KEYS+' AND proposer_task=%s',(*q.key,r['proposer_task'])).fetchone()
            if req is None:continue
            if req['expires']>at:return False
            execution=db.execute('SELECT state FROM '+execution_table+' WHERE '+_KEYS+' AND proposer_task=%s',(*q.key,r['proposer_task'])).fetchone()
            if execution is None:
                # REQUESTED but no admission/dispatch; exact deadline is past.
                if q.session.get_task(req[task_col])['state']!='REQUESTED':return False
            elif execution['state'] in ('started','needs_reconcile') or not _settled(db,q,req[task_col]):return False
    return True


def _job_safe(db,q,oid,fid,at):
    row=db.execute('SELECT * FROM p1_job WHERE '+_KEYS+' AND observation=%s AND attempt=1',(*q.key,oid)).fetchone()
    if row is None:
        if db.execute('SELECT 1 FROM k06_work WHERE scope=%s AND feedback=%s AND domain=%s',(q.key[0],fid,'parser')).fetchone():return None
        return 'no_parser_task'
    job=q._job(row)
    require(job['feedback_id']==fid,'retirement_feedback')
    if job['state']=='queued' and job['expires']<=at and _unstarted(db,q,job):
        # Same terminal transition as P1 claim expiry, no model/task admission.
        job=q._update(db,job,state='expired',reason='manifest_expired')
    if job['state'] not in ('expired','blocked','staged','reused_lexical'):return None
    binding=db.execute('SELECT task FROM p2_claim_task WHERE '+_KEYS+' AND observation=%s AND attempt=1',(*q.key,oid)).fetchone()
    if binding is None:
        if not _unstarted(db,q,job):return None
    elif not _settled(db,q,binding['task']):return None
    return job['state']


def _grant(db,q,r,watermark,wire,at):
    f=r['feedback'];seq=r['sequence'];oid=f['observation_id']
    if seq>watermark or f['outcome']!='unknown_format' or f['attempt']!=1 or not r['current'] or r['expires_at_epoch']>at:return None
    d=db.execute('SELECT observation,attempt,source_digest,outcome FROM p2_ingress_disposition WHERE '+_KEYS+' AND sequence=%s',(*q.key,seq)).fetchone()
    if d is None or d['outcome'] not in ('queued','expired','parser_preview_known','material_unavailable'):return None
    # The only legal change to this exact historical intake projection after
    # TTL is loss of retained RAW. All attestation, pin, feedback and preview
    # values must still match the committed source digest.
    require((d['observation'],d['attempt'])==(oid,1) and d['source_digest'] in {content_digest(r),content_digest({**r,'retained':True})},'retirement_disposition')
    feedback=db.execute('SELECT o.feedback,f.fingerprint,f.origin FROM k06_occurrences o JOIN k06_feedback f ON (f.scope,f.id)=(o.scope,o.feedback) WHERE o.scope=%s AND o.stream=%s AND o.observation=%s AND o.revision=1',(*q.key[:2],oid)).fetchone()
    require(feedback is not None and feedback['fingerprint']==content_digest(f) and load_json(feedback['origin'])==f,'retirement_feedback')
    fid=feedback['feedback']
    old=db.execute('SELECT body,digest FROM p8_retirement_grant WHERE '+_KEYS+' AND sequence=%s',(*q.key,seq)).fetchone()
    if old:
        b=load_json(old['body']);require(content_digest(b)==old['digest'] and b['observation']==oid and b['sequence']==seq and b['policy_digest']==wire['digest'] and b['input_digest']==f['input_digest'] and b['source_digest']==d['source_digest'],'retirement_grant_integrity')
        return {'body':b,'digest':old['digest']}
    state=_job_safe(db,q,oid,fid,at)
    if state is None or not _derived_safe(db,q,oid,at):return None
    if d['outcome']=='parser_preview_known':require(r['preview_unique'] and state=='no_parser_task','retirement_preview')
    b={'format':GRANT,'policy_digest':wire['digest'],'sequence':seq,'observation':oid,'attempt':1,
       'source_digest':d['source_digest'],'disposition':d['outcome'],'feedback_id':fid,'feedback_digest':content_digest(f),
       'input_digest':f['input_digest'],'origin_digest':r['origin_digest'],'manifest_pin':r['manifest_pin'],
       'diagnostics_digest':f['diagnostics_digest'],'matches_digest':f['matches_digest'],
       'preview_digest':content_digest(r['preview']) if r['preview'] is not None else None,
       'expires_at_epoch':r['expires_at_epoch'],'terminal_parser_state':state,
       'official_outcome':'unknown_format','material_needed':False,'raw_persisted_here':False}
    digest=content_digest(b)
    db.execute('INSERT INTO p8_retirement_grant VALUES (%s,%s,%s,%s,%s,%s,1,%s,%s)',(*q.key,seq,oid,js(b),digest))
    return {'body':b,'digest':digest}


def export_retirement(root,store,*,authorize):
    require(authorize is True,'retirement_approval')
    root=_private_dir(Path(root).absolute());marker,origin,q=verify_binding(root,store);q._authorized('retirement_export')
    return _export(root,marker,origin,q)


def _export(root,marker,origin,q):
    at=q._now()
    with q.session._native_occurrence_atomic() as db:
        cfg,row=q._cfg(db);q._active(cfg,row)
        policy=_policy(db,q);require(policy is not None,'retirement_policy_missing')
        wire,after=policy;require(wire['body']['binding_digest']==content_digest(marker) and wire['body']['origin_policy_digest']==marker['origin_policy_digest'] and wire['body']['expires_at_epoch']==marker['expires_at_epoch'] and at<wire['body']['expires_at_epoch'],'retirement_policy_binding')
    rows,high=page(root,marker,origin,after,wire['body']['max_batch'],expired_before=at)
    # Rotate past skipped active/uncommitted rows and revisit once bounded
    # scan reaches the end. No permanent head-of-line blocker.
    next_after=rows[-1]['sequence'] if rows else 0
    with q.session._native_occurrence_atomic() as db:
        cfg,row=q._cfg(db);q._active(cfg,row)
        require(_policy(db,q)==policy,'retirement_scan_conflict')
        watermark=db.execute('SELECT sequence FROM p2_ingress_cursor WHERE '+_KEYS,q.key).fetchone()[0]
        granted=[]
        for r in rows:
            g=_grant(db,q,r,watermark,wire,at)
            if g is not None:granted.append(g)
        if next_after!=after:db.execute('UPDATE p8_retirement_policy SET scan_after=%s WHERE '+_KEYS,(next_after,*q.key))
    _write(root,POLICY_FILE,wire,immutable=True)
    # An empty sweep need not erase a still-consumable prior grant file.
    if granted:
        b={'format':BATCH,'policy_digest':wire['digest'],'binding_digest':content_digest(marker),'watermark':watermark,'grants':granted}
        batch={'body':b,'digest':content_digest(b)};validate_batch(batch)
        _write(root,GRANT_FILE,batch)
    return {'grants':len(granted),'scan_after':next_after,'watermark':watermark,'provider_calls_added_by_command':0}
