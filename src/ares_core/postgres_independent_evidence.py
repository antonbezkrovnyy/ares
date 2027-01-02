"""PG pending independent review + actual observed parser preview evidence.
The proposer never labels its own controls. An observed unique parse is a
structural fact, not an expected semantic label, a reviewer result, or authority
for normalization, taxonomy, K01 publication or full native activation.
"""
from .contracts import content_digest,load_json,validate_id
from .postgres_occurrence_queue import require,js,_KEYS,digest,pos
from .domains.rules import reference_shape

SEED='ares.pg.independent-review-seed/1'
OBSERVED='ares.pg.independent-observed-parser-evidence/1'
REQUEST='ares.pg.independent-review-request/1'
REVIEW_KIND='parser.independent-review'
REVIEW_GOAL={'criterion':'independent_observed_parser_review','owner':'parser','candidate_output_excluded_from_initial_review':True,'semantic_ground_truth_verified':False,'external_dispatch_authority':False}

def _identity(q):return {'scope':q.scope,'stream':q.stream,'source':q.source,'operator_id':q.operator}

def seed_publication(db,q,pub,candidate):
    """Called in the same PG transaction as the P3 publication."""
    if pub['state'] not in ('provisional_published','reused_existing_lexical'):return None
    require(pub['normalization_authority'] is False and pub['capture_semantics_verified'] is False and pub['independent_controls_passed'] is False and all(pub[k]==v for k,v in _identity(q).items()),'review_seed')
    reference_shape(pub['parser']);oid=validate_id(pub['observation']);require(pub['attempt']==1 and candidate['task_id']==pub['task_id'] and candidate['candidate_digest']==pub['candidate_digest'] and candidate['observation']==oid and candidate['attempt']==1,'review_seed')
    m=candidate['manifest'];expires=m['expires_at_epoch'];require(pos(expires) and digest(m['input_digest']) and m['observation_id']==oid,'review_seed')
    doc={'format':SEED,**_identity(q),'observation':oid,'attempt':1,'expires_at_epoch':expires,'proposer_task_id':pub['task_id'],'proposer_candidate_digest':pub['candidate_digest'],'publication_digest':content_digest(pub),'parser_ref':pub['parser'],'overlay_id':pub['pin']['overlay_id'],'source_manifest_digest':candidate['manifest_digest'],'input_digest':m['input_digest'],'state':'awaiting_independent_evidence','reviewer_task_id':None,'independent_controls_verified':False,'capture_semantics_verified':False,'normalization_authority':False,'taxonomy_authority':False,'raw_persisted_here':False}
    old=_read_seed(db,q,oid)
    if old is not None:
        require(old==doc,'review_seed_conflict');return old
    db.execute('INSERT INTO p4_review_seed VALUES (%s,%s,%s,%s,%s,1,%s,%s,%s)',(*q.key,oid,expires,js(doc),content_digest(doc)))
    return doc

def _read_seed(db,q,oid):
    row=db.execute('SELECT body,digest,expires FROM p4_review_seed WHERE '+_KEYS+' AND observation=%s AND attempt=1',(*q.key,oid)).fetchone()
    if row is None:return None
    d=load_json(row['body']);require(content_digest(d)==row['digest'] and d['format']==SEED and d['observation']==oid and d['attempt']==1 and d['expires_at_epoch']==row['expires'] and all(d[k]==v for k,v in _identity(q).items()),'review_seed_integrity')
    pub=db.execute('SELECT body,digest FROM p3_publication WHERE '+_KEYS+' AND observation=%s AND attempt=1',(*q.key,oid)).fetchone()
    require(pub is not None and content_digest(load_json(pub['body']))==pub['digest']==d['publication_digest'],'review_seed_integrity')
    return d

def observe_preview(db,q,r,*,effective_expiry):
    """Record an independent source occurrence from actual native F07 metadata.

    Existing pre-migration F07 receipts without matched parser identity remain
    unclassified. The actual historical PG artifact must contain the selected
    provisional ref. No material is copied; repeated content is not independent
    holdout evidence even when its delivery identity is distinct.
    """
    preview=r.get('preview');f=r['feedback']
    if not preview or preview.get('matched_parser') is None or preview['state']!='unique_match' or f['attempt']!=1:return None
    require(pos(effective_expiry) and effective_expiry<=r['expires_at_epoch'],'review_expiry')
    if not r['retained'] or q._now()>=effective_expiry:return None
    parser=preview['matched_parser'];reference_shape(parser)
    from .postgres_overlay_registry import _overlay
    row=db.execute('SELECT 1 FROM p3_overlay WHERE '+_KEYS+' AND overlay_id=%s',(*q.key,preview['overlay_id'])).fetchone()
    require(row is not None,'review_overlay_missing');overlay=_overlay(db,q,preview['overlay_id'])
    require(preview['artifact_digest']==overlay['pin']['artifact_digest'] and preview['baseline_pin']==overlay['pin']['baseline_pin']==r['manifest_pin'],'review_overlay_binding')
    selected=[x for x in overlay['provisional_rules'] if x['parser']==parser]
    if not selected:return None # actual baseline/non-provisional match
    require(len(selected)==1 and selected[0]['capture_semantics_verified'] is False,'review_parser_binding');selected=selected[0]
    from .postgres_lexical_candidate import PostgreSQLLexicalCandidates
    row=db.execute('SELECT observation,attempt FROM p3_candidate WHERE scope=%s AND task=%s',(q.key[0],selected['task_id'])).fetchone()
    require(row is not None,'review_proposer_missing');original=PostgreSQLLexicalCandidates(q)._row(db,row['observation'],row['attempt'])
    require(original is not None,'review_proposer_missing');b,rule=original
    require(b['task_id']==selected['task_id'] and b['candidate_digest']==selected['candidate_digest']==parser['digest'],'review_proposer_binding')
    seed=_read_seed(db,q,b['observation'])
    if seed is None:
        # Migration from an existing P3 publication is metadata-only. Re-read
        # the exact immutable publication and seed it; no model or raw access.
        from .postgres_overlay_registry import PostgreSQLProvisionalPublisher
        p=PostgreSQLProvisionalPublisher(q)._receipt(db,b['observation'],1)
        require(p is not None and p['parser']==parser,'review_seed_missing')
        seed=seed_publication(db,q,p,b)
    require(seed is not None and seed['parser_ref']==parser,'review_seed_missing')
    oid=validate_id(f['observation_id']);require(oid!=b['observation'] and f['scope']==q.scope and f['source']==q.source and f['stream_id']==q.stream and digest(f['input_digest']) and digest(r['origin_digest']),'review_observation_binding')
    distinct=f['input_digest']!=b['manifest']['input_digest']
    d={'format':OBSERVED,**_identity(q),'observation':oid,'attempt':1,'input_digest':f['input_digest'],'origin_digest':r['origin_digest'],'expires_at_epoch':effective_expiry,'source_mode_digest':f['mode_digest'],'parser_ref':parser,'proposer_task_id':b['task_id'],'proposer_observation':b['observation'],'source_review_seed_digest':content_digest(seed),'overlay_id':preview['overlay_id'],'preview_digest':content_digest(preview),'distinct_from_teaching_content':distinct,'evidence_kind':'observed_unique_parser_match','expected_capture_semantics':None,'independent_controls_verified':False,'capture_semantics_verified':False,'normalization_authority':False,'taxonomy_authority':False,'raw_persisted_here':False}
    db.execute('INSERT INTO p4_observed_evidence VALUES (%s,%s,%s,%s,%s,1,%s,%s,%s,%s,%s,%s)',(*q.key,oid,b['task_id'],f['input_digest'],d['expires_at_epoch'],distinct,js(d),content_digest(d)))
    if distinct:_request_review(db,q,d,f)
    return d

def _review_request(db,q,proposer_task):
    row=db.execute('SELECT body,digest,reviewer_task,observation,expires FROM p4_review_request WHERE '+_KEYS+' AND proposer_task=%s',(*q.key,validate_id(proposer_task))).fetchone()
    if row is None:return None
    d=load_json(row['body']);require(content_digest(d)==row['digest'] and d['format']==REQUEST and d['proposer_task_id']==proposer_task and d['reviewer_task_id']==row['reviewer_task'] and d['observation']==row['observation'] and d['expires_at_epoch']==row['expires'] and all(d[k]==v for k,v in _identity(q).items()),'review_request_integrity')
    task=q.session.get_task(d['reviewer_task_id']);require(task['kind']==REVIEW_KIND and task['owner_domain']=='parser' and task['input_refs']==[d['feedback_ref']] and task['trigger_ref']==d['feedback_ref'] and task['goal_criteria']==REVIEW_GOAL,'review_task_integrity')
    return d,task

def _request_review(db,q,observed,feedback):
    # One independent review task for the parser's selected progenitor, not an
    # unknown-input grouping key. All source occurrences retain exact identity.
    require(observed['distinct_from_teaching_content'] is True and q._now()<observed['expires_at_epoch'],'review_request_evidence')
    old=_review_request(db,q,observed['proposer_task_id'])
    if old is not None:return old[0]
    oid=observed['observation'];row=db.execute('''SELECT o.feedback,f.fingerprint,f.origin FROM k06_occurrences o JOIN k06_feedback f ON f.scope=o.scope AND f.id=o.feedback WHERE o.scope=%s AND o.stream=%s AND o.observation=%s AND o.revision=1''',(*q.key[:2],oid)).fetchone()
    require(row is not None and load_json(row['origin'])==feedback and content_digest(feedback)==row['fingerprint'],'review_feedback')
    fid=validate_id(row['feedback']);fref={'entity':{'scope':q.scope,'kind':'runtime_feedback','id':fid},'revision':1,'content_digest':row['fingerprint']}
    from .postgres_occurrence_control import op
    tid=op([REQUEST,list(q.key),observed['proposer_task_id'],oid]);operation=op([REQUEST,tid,'request'])
    task=q.session.create_task(tid,owner_domain='parser',kind=REVIEW_KIND,operation_id=operation,trigger_ref=fref,input_refs=[fref],goal_criteria=REVIEW_GOAL)
    require(task['state']=='REQUESTED' and task['task_id']==tid and tid!=observed['proposer_task_id'],'review_task')
    d={'format':REQUEST,**_identity(q),'proposer_task_id':observed['proposer_task_id'],'reviewer_task_id':tid,'observation':oid,'attempt':1,'observation_evidence_digest':content_digest(observed),'feedback_ref':fref,'expires_at_epoch':observed['expires_at_epoch'],'state':'requested','external_dispatch_authority':False,'capture_semantics_verified':False,'normalization_authority':False,'taxonomy_authority':False,'raw_persisted_here':False}
    db.execute('INSERT INTO p4_review_request VALUES (%s,%s,%s,%s,%s,%s,%s,1,%s,%s,%s)',(*q.key,observed['proposer_task_id'],tid,oid,d['expires_at_epoch'],js(d),content_digest(d)))
    return d

class PostgreSQLIndependentEvidence:
    def __init__(self,queue):self.q=queue;self.session=queue.session
    def get(self,observation):
        self.q._authorized('independent_evidence_read')
        with self.session._native_occurrence_atomic() as db:return _read_seed(db,self.q,validate_id(observation))
    def request(self,proposer_task):
        self.q._authorized('independent_evidence_read')
        with self.session._native_occurrence_atomic() as db:return _review_request(db,self.q,proposer_task)
    def status(self):
        q=self.q;q._authorized('independent_evidence_read');now=q._now()
        with self.session._native_occurrence_atomic() as db:
            seeds=db.execute('SELECT count(*),count(*) FILTER(WHERE expires>%s) FROM p4_review_seed WHERE '+_KEYS,(now,*q.key)).fetchone()
            rows=db.execute('SELECT count(*),count(*) FILTER(WHERE distinct_from_teaching),count(DISTINCT (proposer_task,input_digest)) FILTER(WHERE distinct_from_teaching AND expires>%s) FROM p4_observed_evidence WHERE '+_KEYS,(now,*q.key)).fetchone()
            requests=db.execute('SELECT count(*),count(*) FILTER(WHERE expires>%s) FROM p4_review_request WHERE '+_KEYS,(now,*q.key)).fetchone()
            executions=db.execute('SELECT state,count(*) FROM p4_review_execution WHERE '+_KEYS+' GROUP BY state',q.key).fetchall();states={r[0]:r[1] for r in executions}
            verdicts={r[0]:r[1] for r in db.execute("SELECT body::jsonb->>'verdict',count(*) FROM p4_review_execution WHERE "+_KEYS+" AND state='reviewed' GROUP BY body::jsonb->>'verdict'",q.key).fetchall()};require(set(verdicts)<= {'agree','disagree','insufficient'},'review_execution_integrity')
            drafts=db.execute('SELECT count(*),count(*) FILTER(WHERE expires>%s) FROM p5_norm_draft_request WHERE '+_KEYS,(now,*q.key)).fetchone();draft_states={r[0]:r[1] for r in db.execute('SELECT state,count(*) FROM p5_norm_draft_execution WHERE '+_KEYS+' GROUP BY state',q.key).fetchall()}
            taxa=db.execute('SELECT count(*),count(*) FILTER(WHERE expires>%s) FROM p6_tax_draft_request WHERE '+_KEYS,(now,*q.key)).fetchone();tax_states={r[0]:r[1] for r in db.execute('SELECT state,count(*) FROM p6_tax_draft_execution WHERE '+_KEYS+' GROUP BY state',q.key).fetchall()}
        return {'taxonomy_draft_requests':taxa[0],'taxonomy_draft_source_within_deadline':taxa[1],'taxonomy_draft_execution_states':tax_states,'taxonomy_drafts_semantically_verified':0,'normalization_draft_requests':drafts[0],'normalization_draft_source_within_deadline':drafts[1],'normalization_draft_execution_states':draft_states,'normalization_drafts_semantically_verified':0,'reviewer_execution_states':states,'reviewer_model_verdicts':verdicts,'reviewer_tasks_requested':requests[0],'reviewer_source_within_deadline':requests[1],'pending_independent_review':seeds[0],'source_seed_within_deadline':seeds[1],'source_seed_expired':seeds[0]-seeds[1],'observed_unique_previews':rows[0],'observations_distinct_from_teaching_content':rows[1],'distinct_observed_content_within_deadline':rows[2],'independently_verified_semantics':0,'reviewer_tasks_started':sum(states.values()),'normalization_authority':False,'taxonomy_authority':False,'raw_persisted_here':False}
