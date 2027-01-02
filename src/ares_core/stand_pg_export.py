"""Read-only owner-local export of PG rule authority, never source examples.
Content-addressed JSON objects, manifest last; not promotion, sharing, import,
or vendor SDK verification. No provider, raw DB or legacy control DB access.
"""
import argparse,os,tempfile
from contextlib import contextmanager
from pathlib import Path
from .contracts import canonical_json,content_digest,digest_bytes,load_json,MAX_WIRE_BYTES,MAX_INT
from .runtime_stand import CONFIG,_read_json,_decode_config,_private_dir,_owned_file
from .postgres_control_binding import local_marker,queue_for
from .postgres_occurrence_queue import require,_KEYS,js,digest
from .postgres_overlay_registry import _overlay,pin_for,PostgreSQLProvisionalPublisher
from .postgres_lexical_candidate import PostgreSQLLexicalCandidates
from .domains.rules import RuleSet,ref,parser_shape,normalization_shape,taxonomy_shape
from .stand_live_lexical import check_rule
FORMAT='ares.pg.owner-knowledge-export/1'
OBJECT='ares.pg.owner-knowledge-object/1'

@contextmanager
def _read_snapshot(store):
    # Dedicated owner export read port. MVCC repeatable snapshot does not take
    # the F02 write advisory lock, so live workers can commit concurrently.
    # The database itself rejects any write in the transaction.
    from .postgres import PostgreSQLStateStore
    require(type(store) is PostgreSQLStateStore,'export_binding')
    with store._lock:
        require(not getattr(store._local,'depth',0),'export_nested_transaction')
        with store._connection.transaction():
            store._connection.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
            yield store._connection


def export_binding(root,store):
    """Immutable installed identity, even after intake/egress consent expires.
    Read only marker and stand config; no F07 or SQLite business connection.
    """
    root=_private_dir(Path(root).absolute());d=local_marker(root)
    config=_read_json(root/CONFIG,32*1024,private=True);scope,source,operator,_,_=_decode_config(config)
    require(store.schema==d['schema'] and (scope,source,operator,content_digest(config))==(d['scope'],d['source'],d['operator_id'],d['config_digest']),'export_binding')
    q=queue_for(store,d);q._authorized('knowledge_export')
    with _read_snapshot(store) as db:
        row=db.execute('SELECT body,digest FROM p2_control_binding WHERE '+_KEYS,q.key).fetchone()
        require(row is not None and tuple(row)==(js(d),content_digest(d)),'export_binding')
        policy=db.execute('SELECT body,digest FROM p1_queue WHERE '+_KEYS,q.key).fetchone()
        require(policy is not None and content_digest(load_json(policy[0]))==policy[1] and load_json(policy[0])['queue_policy_digest']==content_digest(d),'export_binding')
    return d,q


def _summary(proof):
    fields=('passed','prior_regression_passed','prior_rows','structural_negative_controls','structural_negative_passed','structural_negative_digest','provisional_eligible','capture_semantics_verified','independent_controls_passed')
    require(type(proof) is dict and all(k in proof for k in fields) and proof['capture_semantics_verified'] is False and proof['independent_controls_passed'] is False,'export_proof')
    v={k:proof[k] for k in fields}
    require(all(type(v[k]) is bool for k in ('passed','prior_regression_passed','structural_negative_passed','provisional_eligible','capture_semantics_verified','independent_controls_passed')) and all(type(v[k]) is int and v[k]>=0 for k in ('prior_rows','structural_negative_controls')),'export_proof')
    return v


def _candidate(db,q,candidates,publisher,oid,attempt):
    found=candidates._row(db,oid,attempt);require(found is not None,'export_candidate');body,rule=found
    require(check_rule(rule)==rule and rule['source']==q.source and body['proof']['candidate_digest']==content_digest(rule)==body['candidate_digest'],'export_candidate')
    summary=_summary(body['proof']);require(summary['passed'],'export_candidate')
    pub=publisher._receipt(db,oid,attempt);publication=None
    if pub is not None:
        require((pub['observation'],pub['attempt'],pub['task_id'],pub['candidate_digest'])==(oid,attempt,body['task_id'],body['candidate_digest']) and pub['capture_semantics_verified'] is False and pub['independent_controls_passed'] is False and pub['normalization_authority'] is False,'export_publication')
        require(pub['state'] in ('provisional_published','reused_existing_lexical','blocked_conflict','blocked_not_eligible'),'export_publication')
        publication={'state':pub['state'],'receipt_digest':content_digest(pub),'operation_id':pub['operation_id'],'parser':pub['parser'],'pin':pub['pin'],'publication_proof_digest':content_digest(pub['proof']) if pub['proof'] is not None else None}
        if pub['state']=='provisional_published':
            record=_overlay(db,q,pub['pin']['overlay_id']);require(record['pin']==pub['pin'] and pub['parser']==ref(rule) and any(x['parser']==pub['parser'] and x['task_id']==body['task_id'] and x['proof_digest']==publication['publication_proof_digest'] for x in record['provisional_rules']),'export_publication')
    return {'format':OBJECT,'stage':publication['state'] if publication else 'lexical_candidate_staged','domain':'parser','rule':rule,'rule_ref':ref(rule),'candidate_receipt_digest':content_digest(body),'provenance':{'observation_id':oid,'attempt':attempt,'task_id':body['task_id'],'operation_id':body['operation_id'],'source_manifest_digest':body['manifest_digest'],'candidate_ref':body['candidate_ref'],'candidate_digest':body['candidate_digest'],'proof_digest':content_digest(body['proof']),'trace_witness_digest':body['trace']['witness_digest']},'proof':summary,'publication':publication,'capture_semantics_verified':False,'independent_controls_passed':False,'normalization_authority':False,'taxonomy_authority':False}


def _draft_request(db,q,proposer,domain,receipt):
    # Fixed SQL and direct immutable F02 task read in the same read-only MVCC
    # snapshot. Do not call a session method that acquires the writer lock.
    if domain=='normalization':
        from .postgres_provisional_normalization import REQUEST,KIND,GOAL
        query='SELECT body,digest,draft_task,expires FROM p5_norm_draft_request WHERE '+_KEYS+' AND proposer_task=%s'
    else:
        from .postgres_provisional_taxonomy import REQUEST,KIND,GOAL
        query='SELECT body,digest,draft_task,expires FROM p6_tax_draft_request WHERE '+_KEYS+' AND proposer_task=%s'
    row=db.execute(query,(*q.key,proposer)).fetchone();require(row is not None,'export_draft_request')
    request=load_json(row['body']);require(content_digest(request)==row['digest']==receipt['request_digest'] and request['format']==REQUEST and request['proposer_task_id']==proposer and request['draft_task_id']==row['draft_task']==receipt['draft_task_id'] and request['expires_at_epoch']==row['expires'] and (request['scope'],request['stream'],request['source'],request['operator_id'])==(q.scope,q.stream,q.source,q.operator),'export_draft_request')
    task_row=db.execute("SELECT value FROM f02_history WHERE scope=%s AND kind='task' AND id=%s ORDER BY revision DESC LIMIT 1",(q.key[0],receipt['draft_task_id'])).fetchone();require(task_row is not None,'export_draft_task')
    task=load_json(task_row[0]);require(task['task_id']==receipt['draft_task_id'] and task['scope']==q.scope and task['kind']==KIND and task['owner_domain']==domain and task['state']=='SUCCEEDED' and task['input_refs']==request['input_refs'] and task['trigger_ref']==request['input_refs'][0] and task['goal_criteria']==GOAL,'export_draft_task')
    return request


def _draft(db,q,proposer,domain):
    from .postgres_provisional_normalization import _execution as norm_execution
    from .postgres_provisional_taxonomy import _execution as tax_execution
    from .postgres_independent_review import _execution as review_execution
    pair=(norm_execution if domain=='normalization' else tax_execution)(db,q,proposer);require(pair is not None,'export_draft')
    receipt,rule=pair;require(rule is not None and receipt['state'] in (('drafted',) if domain=='normalization' else ('drafted','proposed_unverified')) and (receipt['scope'],receipt['stream'],receipt['source'],receipt['operator_id'])==(q.scope,q.stream,q.source,q.operator) and content_digest(rule)==receipt['candidate_digest'],'export_draft')
    flags=('semantic_ground_truth_verified','independent_controls_verified','publication_authority','activation_authority');proof=receipt['proof']
    require(all(receipt[k] is False and proof[k] is False for k in flags),'export_draft_proof')
    request=_draft_request(db,q,proposer,domain,receipt)
    row=db.execute('SELECT observation,attempt FROM p3_candidate WHERE '+_KEYS+' AND task=%s',(*q.key,proposer)).fetchone();require(row is not None,'export_draft_parser')
    candidate,parser=PostgreSQLLexicalCandidates(q)._row(db,row['observation'],row['attempt']);require(candidate['task_id']==proposer,'export_draft_parser')
    review=review_execution(db,q,proposer);require(review is not None and review['state']=='reviewed' and review['verdict']=='agree' and review['capture_semantics_verified'] is False and review['normalization_authority'] is False,'export_draft_review')
    upstream=ref(parser);chain={'parser':upstream,'parser_candidate_receipt_digest':content_digest(candidate),'review_receipt_digest':content_digest(review)}
    if domain=='normalization':
        normalization_shape(rule);require(rule['parser']==upstream and request['review_receipt_digest']==content_digest(review) and request['observed_capture_map_digest']==proof['input_capture_map_digest'] and proof['native_parity'] is True and proof['draft_applicable'] is True and proof['observed_outcome']=='normalized','export_draft_proof')
        fields=('native_parity','native_output_digest','artifact_digest','input_capture_map_digest','observed_outcome','draft_applicable',*flags)
        stage='provisional_normalization_draft'
    else:
        taxonomy_shape(rule);norm,norm_rule=norm_execution(db,q,proposer);require(norm_rule is not None and norm['state']=='drafted' and rule['normalization']==ref(norm_rule) and request['normalization_draft_task_id']==norm['draft_task_id'] and request['normalization_draft_receipt_digest']==content_digest(norm) and request['observed_normalized_stage_digest']==norm['proof']['native_output_digest']==proof['input_normalized_stage_digest'],'export_draft_norm')
        require(proof['proposal_valid'] is True and proof['class_module_semantics_approved'] is False and proof['draft_applicable'] is (receipt['state']=='drafted'),'export_draft_proof')
        if receipt['state']=='drafted':require(proof['native_preview_executed'] is True and proof['native_parity'] is True and proof['observed_outcome']=='classified','export_draft_proof')
        upstream=ref(norm_rule);chain.update(normalizer=upstream,normalization_receipt_digest=content_digest(norm))
        fields=('proposal_valid','matches_owner_catalog','class_module_semantics_approved','input_normalized_stage_digest','native_preview_executed','native_parity','native_output_digest','artifact_digest','observed_outcome','draft_applicable','reason',*flags)
        stage='provisional_taxonomy_draft' if receipt['state']=='drafted' else 'taxonomy_proposed_unverified'
    # A model-proposed mapping can contain source-specific literals. Export
    # owner-authored rule code, never the source capture map or normalized values.
    require(set(proof)==set(fields) and receipt['trace']['raw_trace_persisted'] is False and digest(receipt['trace']['witness_digest']),'export_draft_proof')
    require(all(v is None or digest(v) for k,v in proof.items() if k.endswith('_digest')),'export_draft_proof')
    if domain=='taxonomy':require(proof['observed_outcome'] in (None,'classified','taxonomy_error') and proof['reason'] in (None,'upstream_interface_incomplete') and all(type(proof[k]) is bool for k in ('proposal_valid','matches_owner_catalog','class_module_semantics_approved','native_preview_executed','native_parity','draft_applicable')),'export_draft_proof')
    return {'format':OBJECT,'stage':stage,'domain':domain,'rule':rule,'rule_ref':ref(rule),'execution_receipt_digest':content_digest(receipt),'upstream_ref':upstream,'provenance':{'proposer_task_id':proposer,'draft_task_id':receipt['draft_task_id'],'request_digest':receipt['request_digest'],'policy_digest':receipt['policy_digest'],'proof_digest':content_digest(proof),'trace_witness_digest':receipt['trace']['witness_digest'],**chain},'proof':{k:proof[k] for k in fields},**dict.fromkeys(flags,False)}


def _collect_derived(db,q,d,*,max_candidates,include_candidates):
    result=[];summary={}
    for domain,table in (('normalization','p5_norm_draft_execution'),('taxonomy','p6_tax_draft_execution')):
        states=dict(db.execute('SELECT state,count(*) FROM '+table+' WHERE '+_KEYS+' GROUP BY state',q.key).fetchall());summary[domain+'_draft_states']=states
        if include_candidates:
            count=sum(states.get(k,0) for k in ('drafted','proposed_unverified'));require(count<=max_candidates,'export_derived_limit')
            rows=db.execute("SELECT proposer_task FROM "+table+" WHERE "+_KEYS+" AND state IN ('drafted','proposed_unverified') ORDER BY proposer_task",q.key).fetchall();require(len(rows)==count,'export_draft')
            for row in rows:result.append((domain+'-draft',_draft(db,q,row[0],domain)))
    from .runtime_pg_chain_cache import validate_cache
    from .postgres_independent_review import _execution as review_execution
    from .postgres_provisional_normalization import _execution as norm_execution
    from .postgres_provisional_taxonomy import _execution as tax_execution
    count=db.execute('SELECT count(*) FROM p7_chain_cache WHERE '+_KEYS,q.key).fetchone()[0];require(count<=max_candidates,'export_chain_limit')
    rows=db.execute('SELECT generation,body,digest FROM p7_chain_cache WHERE '+_KEYS+' ORDER BY generation',q.key).fetchall();require(len(rows)==count,'export_chain');latest=None
    for generation,row in enumerate(rows,1):
        wire={'body':load_json(row['body']),'digest':row['digest']};body=validate_cache(wire)
        require(body['generation']==row['generation']==generation and body['binding_digest']==content_digest(d) and (body['baseline_pin']['scope'],body['baseline_pin']['source_id'])==(q.scope,q.source),'export_chain')
        overlay=_overlay(db,q,body['parser_overlay_id']);require(overlay['pin']['artifact_digest']==body['parser_overlay_artifact_digest'] and overlay['pin']['baseline_pin']==body['baseline_pin'],'export_chain')
        entries=[]
        for entry in body['entries']:
            proposer=entry['proposer_task_id'];require(any(x['task_id']==proposer and x['parser']==entry['parser'] and x['candidate_digest']==entry['parser_candidate_digest'] for x in overlay['provisional_rules']),'export_chain');review=review_execution(db,q,proposer);norm,normalizer=norm_execution(db,q,proposer)
            require(review is not None and content_digest(review)==entry['review_digest'] and norm['state']=='drafted' and content_digest(norm)==entry['normalization_receipt_digest'] and ref(normalizer)==entry['normalizer'] and norm['proof']['artifact_digest']==entry['normalization_artifact']['artifact_digest'],'export_chain')
            if entry['taxonomy'] is not None:
                tax,taxonomy=tax_execution(db,q,proposer);require(tax['state']=='drafted' and content_digest(tax)==entry['taxonomy_receipt_digest'] and ref(taxonomy)==entry['taxonomy'] and tax['proof']['artifact_digest']==entry['taxonomy_artifact']['artifact_digest'],'export_chain')
            entries.append({k:entry[k] for k in ('proposer_task_id','parser_candidate_digest','review_digest','normalization_receipt_digest','taxonomy_receipt_digest','parser','normalizer','taxonomy')}|{'normalization_artifact_digest':entry['normalization_artifact']['artifact_digest'],'taxonomy_artifact_digest':entry['taxonomy_artifact']['artifact_digest'] if entry['taxonomy_artifact'] is not None else None})
        reference={'format':OBJECT,'stage':'provisional_chain_cache_generation','generation':generation,'cache_digest':wire['digest'],'source_digest':body['source_digest'],'runtime_digest':body['runtime_digest'],'parser_overlay_id':body['parser_overlay_id'],'parser_overlay_artifact_digest':body['parser_overlay_artifact_digest'],'baseline_pin':body['baseline_pin'],'entries':entries,'semantic_ground_truth_verified':False,'publication_authority':False,'activation_authority':False}
        result.append(('provisional-chain-generation-ref',reference));latest=reference
        if generation==count:result.append(('provisional-chain-cache-artifact',wire))
    summary['chain_generation_count']=count;summary['latest_chain']=None if latest is None else {k:latest[k] for k in ('generation','cache_digest','source_digest','parser_overlay_id')}
    return summary,result


def _collect_pg(q,d,*,max_candidates,include_candidates):
    q._authorized('knowledge_export');candidates=PostgreSQLLexicalCandidates(q);publisher=PostgreSQLProvisionalPublisher(q);result=[]
    with _read_snapshot(q.session._store) as db:
        head=db.execute('SELECT generation,overlay_id,digest FROM p3_overlay_head WHERE '+_KEYS,q.key).fetchone();overlay=None
        if head is not None:
            record=_overlay(db,q,head['overlay_id']);require(record['generation']==head['generation'] and content_digest(record)==head['digest'],'export_overlay')
            rules=RuleSet.from_dict(record['rules']).to_dict();pin,artifact=pin_for(record['pin']['baseline_pin'],rules,record['pin']['previous_overlay_id']);require(pin==record['pin'] and artifact==record['artifact'],'export_overlay')
            exported=db.execute('SELECT state,digest FROM p3_export WHERE '+_KEYS+' AND generation=%s',(*q.key,head['generation'])).fetchone();require(exported is not None and exported['digest']==head['digest'] and exported['state'] in ('pending','exported'),'export_overlay')
            for selected in record['provisional_rules']:
                match=[r for r in rules['parsers'] if ref(r)==selected['parser']];require(len(match)==1 and selected['capture_semantics_verified'] is False and selected['candidate_digest']==content_digest(match[0]),'export_overlay')
                row=db.execute('SELECT observation,attempt FROM p3_candidate WHERE '+_KEYS+' AND task=%s',(*q.key,selected['task_id'])).fetchone();require(row is not None,'export_overlay')
                proven=_candidate(db,q,candidates,publisher,row['observation'],row['attempt']);require(proven['stage']=='provisional_published' and proven['publication']['parser']==selected['parser'] and proven['publication']['publication_proof_digest']==selected['proof_digest'],'export_overlay')
            parser_rules={'parsers':rules['parsers']}
            if 'parser_components' in rules:parser_rules['parser_components']=rules['parser_components']
            result.append(('parser-overlay-rules',{'format':OBJECT,'stage':'active_pg_parser_overlay','pin':pin,'rules':parser_rules,'provisional_rules':record['provisional_rules'],'normalization_authority':False,'taxonomy_authority':False}))
            result.append(('parser-preview-artifact',artifact))
            overlay={'generation':head['generation'],'pin':pin,'overlay_receipt_digest':head['digest'],'cache_export_state':exported['state'],'runtime_applied_not_probed':True,'provisional_rules':len(record['provisional_rules'])}
        count=db.execute('SELECT count(*) FROM p3_candidate WHERE '+_KEYS,q.key).fetchone()[0]
        if include_candidates:
            require(count<=max_candidates,'export_candidate_limit');rows=db.execute('SELECT observation,attempt FROM p3_candidate WHERE '+_KEYS+' ORDER BY observation,attempt',q.key).fetchall();require(len(rows)==count,'export_candidate')
            for row in rows:result.append(('parser-candidate',_candidate(db,q,candidates,publisher,row['observation'],row['attempt'])))
        derived,objects=_collect_derived(db,q,d,max_candidates=max_candidates,include_candidates=include_candidates);result+=objects
        return {'overlay':overlay,'candidate_count':count,'candidate_bodies_included':include_candidates,'derived':derived},result


def _collect_k01(q,registry,*,max_releases):
    """Read exact bound release snapshot. Non-rule assets are refs only: generic
    contents can contain observations/notes. No evidence read or raw controls.
    """
    with registry._tx() as db:row=db.execute('SELECT digest,body FROM k01_stand_binding WHERE scope=?',(q.session.scope_key,)).fetchone()
    require(row is not None,'export_k01_binding');b=load_json(row[1]);require(content_digest(b)==row[0] and (b['scope'],b['source'],b['operator_id'])==(q.scope,q.source,q.operator),'export_k01_binding');registry._stand_binding(b)
    reader=registry.session(q.scope,q.operator,roles=('owner',));through=reader.snapshot();after=0;objects=[];count=rules=metadata_only=0
    while True:
        page=reader.list_published(after=after,through=through,limit=64)
        if not page:break
        for m in page:
            count+=1;require(count<=max_releases and after<m['ordinal']<=through,'export_k01_limit');after=m['ordinal'];r=m['ref'];require(r['scope']==q.scope,'export_k01_binding')
            base={'format':OBJECT,'stage':'k01_released','ref':r,'ordinal':m['ordinal'],'dependencies':m['dependencies'],'metadata_digest':content_digest(m),'evidence_bodies_included':False}
            if r['kind']=='rule':
                row=reader.read(r);require({k:row[k] for k in m}==m,'export_k01_integrity');body=row['content']
                {'parser':parser_shape,'normalization':normalization_shape,'taxonomy':taxonomy_shape}[r['domain']](body)
                require((body['id'],body['version'])==(r['id'],r['version']),'export_k01_integrity');rules+=1
                objects.append(('k01-released-rule',{**base,'rule':body,'rule_content_digest':content_digest(body),'evidence_refs':row['evidence'],'validation_status':'released_in_k01_not_reverified_by_export'}))
            else:metadata_only+=1;objects.append(('k01-released-asset-ref',{**base,'body_omitted':True}))
    return {'binding_digest':content_digest(b),'snapshot_through':through,'release_count':count,'typed_rule_bodies':rules,'metadata_only_assets':metadata_only,'dependency_closure_complete':False},objects


def _publish(directory,filename,data):
    target=directory/filename;fd,tmp=tempfile.mkstemp(prefix='.pg-export-',dir=directory)
    try:
        with os.fdopen(fd,'wb') as out:out.write(data);out.flush();os.fsync(out.fileno())
        try:os.link(tmp,target,follow_symlinks=False)
        except FileExistsError:pass
    finally:os.unlink(tmp)
    fd=_owned_file(target,writable=False)
    with os.fdopen(fd,'rb') as f:require(f.read(len(data)+1)==data,'export_file_conflict')
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def export(root,store,directory,*,max_candidates,max_k01_releases,max_total_bytes,include_candidates=True,k01_registry=None,authorize):
    require(authorize is True and type(include_candidates) is bool and all(type(v) is int and 0<v<=MAX_INT for v in (max_candidates,max_k01_releases,max_total_bytes)),'export_approval')
    directory=_private_dir(Path(directory).absolute());d,q=export_binding(root,store);pg,objects=_collect_pg(q,d,max_candidates=max_candidates,include_candidates=include_candidates);k01=None
    if k01_registry is not None:k01,extra=_collect_k01(q,k01_registry,max_releases=max_k01_releases);objects+=extra
    refs=[];files={};total=0
    for kind,body in objects:
        data=canonical_json(body);require(len(data)<=MAX_WIRE_BYTES,'export_object_limit');sha=digest_bytes(data);filename=sha+'.'+kind+'.json'
        if filename not in files:files[filename]=data;total+=len(data)
        refs.append({'kind':kind,'sha256':sha,'bytes':len(data),'file':filename})
    manifest={'format':FORMAT,'scope':q.scope,'source':q.source,'operator_id':q.operator,'stream':q.stream,'binding_digest':content_digest(d),'pg':pg,'k01':k01,'objects':refs,'raw_samples_included':False,'control_bodies_included':False,'credentials_included':False,'model_contexts_included':False,'owner_local_only':True,'exchange_authority':False,'import_authority':False,'xp_export_status':'not_generated_requires_approved_mapping_independent_controls_and_official_sdk','limitations':'Rules include authored pattern and derived mapping literals; review locally before any distribution. No capture maps, normalized values, or event samples are exported. Provisional lexical/draft evidence is not semantic ground truth or full normalized XP.'}
    export_id=content_digest(manifest);manifest={**manifest,'export_id':export_id};wire=canonical_json(manifest);require(len(wire)<=MAX_WIRE_BYTES and total+len(wire)<=max_total_bytes,'export_total_limit')
    require(export_binding(root,store)[0]==d,'export_binding')
    for name,data in sorted(files.items()):_publish(directory,name,data)
    name=export_id+'.ares-pg-export.json';_publish(directory,name,wire)
    return {'export_id':export_id,'manifest_file':name,'manifest_sha256':digest_bytes(wire),'objects':len(refs),'bytes':total+len(wire),'candidate_count':pg['candidate_count'],'k01_release_count':k01['release_count'] if k01 else None,'owner_local_only':True,'raw_samples_included':False}


def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('--root',type=Path,default=Path('/var/lib/ares'));p.add_argument('--output-dir',type=Path,required=True);p.add_argument('--max-candidates',type=int,required=True);p.add_argument('--max-k01-releases',type=int,required=True);p.add_argument('--max-total-bytes',type=int,required=True);p.add_argument('--overlay-only',action='store_true');p.add_argument('--include-k01',action='store_true');p.add_argument('--approve-local-export',action='store_true',required=True);a=p.parse_args(argv)
    try:
        from .stand_pg_occurrence_compose import dsn,SCHEMA,verify_app
        from .postgres import PostgreSQLStateStore
        from psycopg.conninfo import make_conninfo
        verify_app()
        with PostgreSQLStateStore(make_conninfo(dsn('app'),options='-c default_transaction_read_only=on'),schema=SCHEMA) as store:
            registry=None
            try:
                if a.include_k01:
                    from . import stand_pg_compose as k01
                    from .knowledge_registry import PostgreSQLKnowledgeRegistry
                    k01.verify_app();registry=PostgreSQLKnowledgeRegistry(make_conninfo(k01.dsn('app'),options='-c default_transaction_read_only=on'),schema=k01.SCHEMA)
                result=export(a.root,store,a.output_dir,max_candidates=a.max_candidates,max_k01_releases=a.max_k01_releases,max_total_bytes=a.max_total_bytes,include_candidates=not a.overlay_only,k01_registry=registry,authorize=a.approve_local_export)
            finally:
                if registry is not None:registry.close()
        print(canonical_json(result).decode(),flush=True);return 0
    except Exception:
        print('{"error":"postgres_knowledge_export.failed_closed"}',flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
