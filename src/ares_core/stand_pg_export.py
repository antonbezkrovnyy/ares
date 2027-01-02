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
from .postgres_occurrence_queue import require,_KEYS,js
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


def _collect_pg(q,*,max_candidates,include_candidates):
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
        return {'overlay':overlay,'candidate_count':count,'candidate_bodies_included':include_candidates},result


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
    directory=_private_dir(Path(directory).absolute());d,q=export_binding(root,store);pg,objects=_collect_pg(q,max_candidates=max_candidates,include_candidates=include_candidates);k01=None
    if k01_registry is not None:k01,extra=_collect_k01(q,k01_registry,max_releases=max_k01_releases);objects+=extra
    refs=[];files={};total=0
    for kind,body in objects:
        data=canonical_json(body);require(len(data)<=MAX_WIRE_BYTES,'export_object_limit');sha=digest_bytes(data);filename=sha+'.'+kind+'.json'
        if filename not in files:files[filename]=data;total+=len(data)
        refs.append({'kind':kind,'sha256':sha,'bytes':len(data),'file':filename})
    manifest={'format':FORMAT,'scope':q.scope,'source':q.source,'operator_id':q.operator,'stream':q.stream,'binding_digest':content_digest(d),'pg':pg,'k01':k01,'objects':refs,'raw_samples_included':False,'control_bodies_included':False,'credentials_included':False,'model_contexts_included':False,'owner_local_only':True,'exchange_authority':False,'import_authority':False,'xp_export_status':'not_generated_requires_approved_mapping_independent_controls_and_official_sdk','limitations':'Rules include authored pattern literals; review locally before any distribution. Provisional lexical evidence is not capture semantics or full normalized XP.'}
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
