"""PG authority -> immutable provisional native chain artifact, no model/raw access.

An independent reviewer agrees on lexical observation; draft proof is native
parity on observed evidence, not verified meaning, publication or activation.
The hot consumer never reads PostgreSQL and never compiles these artifacts.
"""
import os
from pathlib import Path
from uuid import uuid4

from .contracts import canonical_json,content_digest,load_json,MAX_WIRE_BYTES
from .domains.rules import ref
from .postgres_occurrence_queue import require,js,_KEYS
from .postgres_control_binding import verify_binding
from .postgres_overlay_registry import _overlay
from .postgres_lexical_candidate import PostgreSQLLexicalCandidates
from .postgres_independent_review import _execution as review_execution
from .postgres_provisional_normalization import _execution as norm_execution,_request as norm_request
from .postgres_provisional_taxonomy import _execution as tax_execution,_request as tax_request
from .normalization_native_preview import compile_normalization_preview
from .taxonomy_native_preview import compile_taxonomy_preview
from .runtime_stand import CONFIG,_read_json,_decode_config,_owned_file,_private_dir
from .runtime_pg_chain_cache import FORMAT,CACHE,MAX_CHAINS,validate_cache


def _facts(db,q):
    head=db.execute('SELECT generation,overlay_id,digest FROM p3_overlay_head WHERE '+_KEYS,q.key).fetchone()
    if head is None:return None,[]
    overlay=_overlay(db,q,head['overlay_id'])
    require((overlay['generation'],content_digest(overlay))==(head['generation'],head['digest']),'chain_overlay')
    rules={content_digest(x):x for x in overlay['rules']['parsers']}
    facts=[]
    for p in overlay['provisional_rules']:
        proposer=p['task_id']
        n=norm_execution(db,q,proposer)
        if n is None or n[0]['state']!='drafted':continue
        norm,normalizer=n
        r=review_execution(db,q,proposer)
        require(r is not None and r['state']=='reviewed' and r['verdict']=='agree' and
                r['capture_semantics_verified'] is False and r['normalization_authority'] is False,'chain_review')
        nr=norm_request(db,q,proposer)
        require(nr is not None,'chain_norm_request')
        request,task=nr
        require(task['state']=='SUCCEEDED' and task['task_id']==norm['draft_task_id'] and
                content_digest(request)==norm['request_digest'] and request['review_receipt_digest']==content_digest(r) and
                norm['proof']['native_parity'] is True and norm['proof']['draft_applicable'] is True and
                norm['proof']['observed_outcome']=='normalized' and norm['proof']['input_capture_map_digest']==request['observed_capture_map_digest'] and
                all(norm[k] is False and norm['proof'][k] is False for k in ('semantic_ground_truth_verified','independent_controls_verified','publication_authority','activation_authority')),'chain_norm_proof')
        c=db.execute('SELECT observation,attempt FROM p3_candidate WHERE scope=%s AND task=%s',(q.key[0],proposer)).fetchone()
        require(c is not None,'chain_parser_candidate')
        candidate,parser=PostgreSQLLexicalCandidates(q)._row(db,c['observation'],c['attempt'])
        require(candidate['candidate_digest']==p['candidate_digest']==ref(parser)['digest'] and ref(parser)==p['parser'] and rules.get(p['candidate_digest'])==parser and
                normalizer['parser']==ref(parser),'chain_parser_binding')
        taxonomy=tax=None
        t=tax_execution(db,q,proposer)
        if t is not None and t[0]['state']=='drafted':
            tax,taxonomy=t;tr=tax_request(db,q,proposer)
            require(tr is not None,'chain_tax_request')
            treq,ttask=tr
            require(ttask['state']=='SUCCEEDED' and ttask['task_id']==tax['draft_task_id'] and content_digest(treq)==tax['request_digest'] and
                    treq['normalization_draft_task_id']==norm['draft_task_id'] and treq['normalization_draft_receipt_digest']==content_digest(norm) and
                    treq['observed_normalized_stage_digest']==norm['proof']['native_output_digest']==tax['proof']['input_normalized_stage_digest'] and
                    all(tax['proof'][k] is True for k in ('proposal_valid','native_preview_executed','native_parity','draft_applicable')) and
                    tax['proof']['observed_outcome']=='classified' and tax['proof']['class_module_semantics_approved'] is False and
                    all(tax[k] is False and tax['proof'][k] is False for k in ('semantic_ground_truth_verified','independent_controls_verified','publication_authority','activation_authority')) and
                    taxonomy['normalization']==ref(normalizer),'chain_tax_proof')
        # A proposed_unverified taxonomy is intentionally omitted.
        facts.append({'parser':parser,'normalizer':normalizer,'taxonomy':taxonomy,
                      'proposer_task_id':proposer,'parser_candidate_digest':p['candidate_digest'],'review_digest':content_digest(r),
                      'normalization_receipt_digest':content_digest(norm),'normalization_artifact_digest':norm['proof']['artifact_digest'],
                      'taxonomy_receipt_digest':content_digest(tax) if tax else None,'taxonomy_artifact_digest':tax['proof']['artifact_digest'] if tax else None})
    require(len(facts)<=MAX_CHAINS,'chain_limit')
    facts.sort(key=lambda x:x['parser_candidate_digest'])
    return overlay['pin'],facts


def _current(db,q):
    row=db.execute('SELECT generation,body,digest FROM p7_chain_cache WHERE '+_KEYS+' ORDER BY generation DESC LIMIT 1',q.key).fetchone()
    if row is None:return None
    wire={'body':load_json(row['body']),'digest':row['digest']}
    validate_cache(wire)
    require(wire['body']['generation']==row['generation'],'chain_generation')
    return wire


def _entry(scope,f):
    norm=compile_normalization_preview(scope,f['parser'],f['normalizer'])
    require(norm['artifact_digest']==f['normalization_artifact_digest'],'chain_norm_artifact')
    tax=None
    if f['taxonomy'] is not None:
        tax=compile_taxonomy_preview(scope,f['parser'],f['normalizer'],f['taxonomy'])
        require(tax['artifact_digest']==f['taxonomy_artifact_digest'] and tax['normalization_preview']==norm,'chain_tax_artifact')
    return {k:f[k] for k in ('proposer_task_id','parser_candidate_digest','review_digest','normalization_receipt_digest','taxonomy_receipt_digest')}|{
        'parser':ref(f['parser']),'normalizer':ref(f['normalizer']),'taxonomy':ref(f['taxonomy']) if f['taxonomy'] else None,
        'normalization_artifact':norm,'taxonomy_artifact':tax}


def _export(root,wire):
    path=root/CACHE
    if os.path.lexists(path):
        old=_read_json(path,MAX_WIRE_BYTES,private=True);validate_cache(old)
        require(old['body']['binding_digest']==wire['body']['binding_digest'] and old['body']['generation']<=wire['body']['generation'],'chain_export_conflict')
        if old['body']['generation']==wire['body']['generation']:require(old==wire,'chain_export_conflict');return
    tmp=root/('.pg-chain-'+str(uuid4())+'.tmp')
    fd=_owned_file(tmp,create=True)
    try:
        with os.fdopen(fd,'wb') as f:f.write(canonical_json(wire));f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if os.path.lexists(tmp):os.unlink(tmp)
    require(_read_json(path,MAX_WIRE_BYTES,private=True)==wire,'chain_export_readback')


def export_chain(root,store,*,authorize):
    """Compile only changed authority, then CAS/re-export an immutable generation."""
    require(authorize is True,'chain_approval')
    root=_private_dir(Path(root).absolute());marker,_,q=verify_binding(root,store);q._authorized('chain_export')
    # Native binary is already pinned by the owner installation. Artifact
    # receipts prove exact compiler/native identity at draft time.
    _,_,_,_,runtime_digest=_decode_config(_read_json(root/CONFIG,32*1024,private=True))
    with q.session._native_occurrence_atomic() as db:
        cfg,row=q._cfg(db);q._active(cfg,row)
        pin,facts=_facts(db,q);old=_current(db,q)
        if not facts and old is None:return {'state':'no_chain','generation':0}
        require(pin is not None,'chain_overlay')
        source=content_digest({'pin':pin,'facts':facts,'runtime_digest':runtime_digest})
        if old is not None and old['body']['source_digest']==source:
            _export(root,old)
            return {'state':'exported','generation':old['body']['generation'],'cache_digest':old['digest'],'chain_count':len(old['body']['entries'])}
    entries=[_entry(q.scope,f) for f in facts]
    with q.session._native_occurrence_atomic() as db:
        cfg,row=q._cfg(db);q._active(cfg,row)
        require(_facts(db,q)==(pin,facts) and _current(db,q)==old,'chain_export_conflict')
        generation=old['body']['generation']+1 if old else 1
        body={'format':FORMAT,'binding_digest':content_digest(marker),'generation':generation,'source_digest':source,'runtime_digest':runtime_digest,
              'parser_overlay_id':pin['overlay_id'],'parser_overlay_artifact_digest':pin['artifact_digest'],'baseline_pin':pin['baseline_pin'],
              'entries':entries,'provisional':True,'semantic_ground_truth_verified':False}
        wire={'body':body,'digest':content_digest(body)};validate_cache(wire)
        require(len(canonical_json(wire))<=MAX_WIRE_BYTES,'chain_cache_limit')
        db.execute('INSERT INTO p7_chain_cache VALUES (%s,%s,%s,%s,%s,%s,%s)',(*q.key,generation,js(body),wire['digest']))
    # Export after durable commit. A crash here leaves an exact PG generation
    # that the next invocation re-exports, never a locally invented authority.
    with q.session._native_occurrence_atomic() as db:
        require(_current(db,q)==wire,'chain_export_conflict');_export(root,wire)
    return {'state':'exported','generation':generation,'cache_digest':wire['digest'],'chain_count':len(entries)}
