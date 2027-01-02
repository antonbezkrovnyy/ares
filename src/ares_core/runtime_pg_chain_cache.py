"""F07 local projection of a PG-authoritative provisional native chain cache.

Per observation, only safe metadata is retained. Typed captures/normalized
values/classification exist in memory during native execution only; never
modify the baseline result, official bundle, research authority or K01.
"""
import os
from pathlib import Path
from .contracts import canonical_json,content_digest,load_json,MAX_WIRE_BYTES,validate_id
from .domains.rules import reference_shape
from .runtime_stand import _read_json,_need,StandError
from .f07_pilot import RustRuntime

FORMAT='ares.pg.provisional-chain-cache/1'
CACHE='pg-provisional-chain.json'
MAX_CHAINS=32
STATES={'pending','baseline_mismatch','not_retained','parser_nonmatch','no_chain_for_parser',
        'provisional_normalization_error','provisional_normalized','provisional_taxonomy_error',
        'provisional_classified','preview_failed'}
SCHEMA=(
"""CREATE TABLE IF NOT EXISTS pg_chain_cache_artifact(scope BLOB NOT NULL,source TEXT NOT NULL,digest TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(scope,source,digest))""",
"""CREATE TABLE IF NOT EXISTS pg_chain_cache_active(scope BLOB NOT NULL,source TEXT NOT NULL,generation INTEGER NOT NULL,digest TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),PRIMARY KEY(scope,source))""",
"""CREATE TABLE IF NOT EXISTS pg_chain_preview_attempt(observation TEXT PRIMARY KEY REFERENCES obs(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,cache_digest TEXT NOT NULL,body BLOB NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL)""",
)

def need(ok):_need(ok,'chain_cache.integrity')
def _digest(s):return isinstance(s,str) and len(s)==64 and all(c in '0123456789abcdef' for c in s)
def _table(db,name):return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone() is not None

def _artifact(a,format,scope):
    need(type(a) is dict and a['format']==format and a['scope']==scope and
         _digest(a['artifact_digest']) and content_digest({k:v for k,v in a.items() if k!='artifact_digest'})==a['artifact_digest'])

def validate_cache(wire):
    need(type(wire) is dict and set(wire)=={'body','digest'} and content_digest(wire['body'])==wire['digest'])
    b=wire['body']
    need(type(b) is dict and set(b)=={'format','binding_digest','generation','source_digest','runtime_digest','parser_overlay_id',
        'parser_overlay_artifact_digest','baseline_pin','entries','provisional','semantic_ground_truth_verified'} and b['format']==FORMAT and
        type(b['generation']) is int and b['generation']>0 and b['provisional'] is True and b['semantic_ground_truth_verified'] is False and
        all(_digest(b[k]) for k in ('binding_digest','source_digest','runtime_digest','parser_overlay_id','parser_overlay_artifact_digest')) and
        type(b['entries']) is list and len(b['entries'])<=MAX_CHAINS)
    scope=b['baseline_pin']['scope'];source=b['baseline_pin']['source_id'];seen=set()
    for e in b['entries']:
        need(type(e) is dict and set(e)=={'proposer_task_id','parser_candidate_digest','review_digest','normalization_receipt_digest','taxonomy_receipt_digest',
            'parser','normalizer','taxonomy','normalization_artifact','taxonomy_artifact'})
        validate_id(e['proposer_task_id']);reference_shape(e['parser']);reference_shape(e['normalizer'])
        need(e['parser']['digest']==e['parser_candidate_digest'] and e['parser_candidate_digest'] not in seen and
             all(_digest(e[k]) for k in ('parser_candidate_digest','review_digest','normalization_receipt_digest')))
        seen.add(e['parser_candidate_digest']);n=e['normalization_artifact']
        _artifact(n,'ares.ir.normalization-preview/1.0.0',scope)
        need(n['normalizer']['ref']==e['normalizer'] and n['normalizer']['parser']==e['parser'] and
             len(n['parser_preview']['parsers'])==1 and n['parser_preview']['parsers'][0]['ref']==e['parser'] and
             n['parser_preview']['parsers'][0]['source']==source)
        if e['taxonomy'] is None:
            need(e['taxonomy_receipt_digest'] is None and e['taxonomy_artifact'] is None)
        else:
            reference_shape(e['taxonomy']);need(_digest(e['taxonomy_receipt_digest']))
            t=e['taxonomy_artifact'];_artifact(t,'ares.ir.taxonomy-preview/1.0.0',scope)
            need(t['normalization_preview']==n and len(t['taxonomies'])==1 and t['taxonomies'][0]['ref']==e['taxonomy'] and
                 t['taxonomies'][0]['normalization']==e['normalizer'])
    return b

def _record(db,sb,source,digest):
    row=db.execute('SELECT body FROM pg_chain_cache_artifact WHERE scope=? AND source=? AND digest=?',(sb,source,digest)).fetchone()
    need(row is not None)
    b=load_json(row[0]);need(canonical_json(b)==row[0])
    validate_cache({'body':b,'digest':digest})
    return b

def _active(db,sb,source):
    if not _table(db,'pg_chain_cache_active'):return None
    r=db.execute('SELECT generation,digest,enabled FROM pg_chain_cache_active WHERE scope=? AND source=?',(sb,source)).fetchone()
    if r is None or not r['enabled']:return None
    b=_record(db,sb,source,r['digest']);need(b['generation']==r['generation'])
    return r['digest'],b

def _disable(flow,sb,source):
    with flow._tx():
        if _table(flow.db,'pg_chain_cache_active'):
            flow.db.execute('UPDATE pg_chain_cache_active SET enabled=0 WHERE scope=? AND source=? AND enabled=1',(sb,source))

def _sync(ingress):
    """Once per F07 attach. Validate cache and exact parser pin; no compiler/PG."""
    from .runtime_parser_overlay import active
    root=Path(ingress.root);flow=ingress.flow;sb=canonical_json(ingress.scope);source=ingress.source
    path=root/CACHE
    if not os.path.lexists(path):
        _disable(flow,sb,source);return
    marker=_read_json(root/'postgres-control.json',32*1024,private=True)
    wire=_read_json(path,MAX_WIRE_BYTES,private=True);b=validate_cache(wire)
    need(b['binding_digest']==content_digest(marker) and b['runtime_digest']==ingress.runtime_sha256 and
         b['baseline_pin']==ingress.active_pin())
    with flow._tx():
        parser=active(flow.db,sb,source)
        # Parser and chain are separately exported. A legitimate intervening
        # parser publication must never apply a stale chain on a new pin.
        if parser is None or parser['pin']['overlay_id']!=b['parser_overlay_id']:
            if _table(flow.db,'pg_chain_cache_active'):
                flow.db.execute('UPDATE pg_chain_cache_active SET enabled=0 WHERE scope=? AND source=? AND enabled=1',(sb,source))
            return
        need(parser['pin']['artifact_digest']==b['parser_overlay_artifact_digest'])
        for stmt in SCHEMA:flow.db.execute(stmt)
        prior=flow.db.execute('SELECT generation,digest,enabled FROM pg_chain_cache_active WHERE scope=? AND source=?',(sb,source)).fetchone()
        if prior is not None:
            need(prior['generation']<=b['generation'])
            if prior['generation']==b['generation']:
                need(prior['digest']==wire['digest'] and _record(flow.db,sb,source,wire['digest'])==b)
                if not prior['enabled']:flow.db.execute('UPDATE pg_chain_cache_active SET enabled=1 WHERE scope=? AND source=?',(sb,source))
                return
        flow.db.execute('INSERT INTO pg_chain_cache_artifact VALUES(?,?,?,?) ON CONFLICT DO NOTHING',(sb,source,wire['digest'],canonical_json(b)))
        need(_record(flow.db,sb,source,wire['digest'])==b)
        flow.db.execute('INSERT INTO pg_chain_cache_active VALUES(?,?,?,?,1) ON CONFLICT(scope,source) DO UPDATE SET generation=excluded.generation,digest=excluded.digest,enabled=1',(sb,source,b['generation'],wire['digest']))
        # Only a still-retained pending observation can need an older artifact.
        # Old terminal attempts retain only closed metadata + digest.
        flow.db.execute("""DELETE FROM pg_chain_cache_artifact WHERE scope=? AND source=? AND digest<>?
            AND digest NOT IN(SELECT p.cache_digest FROM pg_chain_preview_attempt p JOIN obs o ON o.id=p.observation
              WHERE o.scope=? AND o.source=? AND p.state='pending' AND o.raw IS NOT NULL AND o.outcome='received')""",
            (sb,source,wire['digest'],sb,source))

def sync(ingress):
    """Invalid/missing preview cannot prevent official baseline ingestion."""
    try:_sync(ingress)
    except (StandError,ValueError,TypeError,KeyError,AttributeError,OSError):
        _disable(ingress.flow,canonical_json(ingress.scope),ingress.source)

def bind(db,sb,source,oid,pin,retained,parser_overlay_id):
    selected=_active(db,sb,source)
    if selected is None:return
    digest,b=selected
    if b['parser_overlay_id']!=parser_overlay_id:return
    state='pending' if retained and b['baseline_pin']==pin else 'baseline_mismatch' if b['baseline_pin']!=pin else 'not_retained'
    doc={'cache_digest':digest,'generation':b['generation'],'parser_overlay_id':parser_overlay_id,'state':state,
         'parser':None,'normalizer':None,'taxonomy':None,'parser_stage_digest':None,'normalization_stage_digest':None,
         'taxonomy_stage_digest':None,'normalized_field_count':None,'semantic_ground_truth_verified':False}
    db.execute('INSERT INTO pg_chain_preview_attempt VALUES(?,?,?,?,?)',(oid,digest,canonical_json(doc),content_digest(doc),state))

def _attempt(db,oid):
    if not _table(db,'pg_chain_preview_attempt'):return None
    r=db.execute('SELECT cache_digest,body,digest,state FROM pg_chain_preview_attempt WHERE observation=?',(oid,)).fetchone()
    if r is None:return None
    d=load_json(r['body']);need(canonical_json(d)==r['body'] and content_digest(d)==r['digest'] and d['state']==r['state'] and d['cache_digest']==r['cache_digest'] and d['state'] in STATES and
         d['semantic_ground_truth_verified'] is False)
    return d

def observe(db,row,pin,binary,parser_overlay_id,result):
    doc=_attempt(db,row['id'])
    if doc is None or doc['state']!='pending':return
    b=_record(db,row['scope'],row['source'],doc['cache_digest'])
    need(b['generation']==doc['generation'] and b['baseline_pin']==pin and b['parser_overlay_id']==parser_overlay_id==doc['parser_overlay_id'])
    state='parser_nonmatch'
    if result is None:state='preview_failed'
    elif result['outcome']=='unique_match':
        doc['parser']=result['parser'];doc['parser_stage_digest']=content_digest(result)
        matching=[e for e in b['entries'] if e['parser']==result['parser']]
        need(len(matching)<=1)
        if not matching:state='no_chain_for_parser'
        else:
            e=matching[0];doc['normalizer']=e['normalizer']
            try:
                native=RustRuntime(binary,isolated_environment=True)
                def stage(v):return [{'scope':load_json(row['scope']),'source':row['source'],'observation_id':row['id'],'stage':v}]
                rows=native._call('normalize-preview',e['normalization_artifact'],stage(result));need(type(rows) is list and len(rows)==1)
                n=rows[0];need(set(n)=={'outcome','diagnostics','normalization','values'} and n['normalization']==e['normalizer'] and n['outcome'] in ('normalized','normalization_error') and type(n['values']) is dict)
                doc['normalization_stage_digest']=content_digest(n);doc['normalized_field_count']=len(n['values'])
                state='provisional_normalized' if n['outcome']=='normalized' else 'provisional_normalization_error'
                if n['outcome']=='normalized' and e['taxonomy_artifact'] is not None:
                    doc['taxonomy']=e['taxonomy']
                    got=native._call('taxonomy-preview',e['taxonomy_artifact'],stage(n));need(type(got) is list and len(got)==1)
                    t=got[0];need(t['outcome'] in ('classified','taxonomy_error'))
                    if t['outcome']=='classified':need(t['taxonomy']==e['taxonomy'])
                    else:need(set(t)=={'outcome','diagnostics'})
                    doc['taxonomy_stage_digest']=content_digest(t)
                    state='provisional_classified' if t['outcome']=='classified' else 'provisional_taxonomy_error'
            except Exception:state='preview_failed'
    doc['state']=state
    need(db.execute("UPDATE pg_chain_preview_attempt SET body=?,digest=?,state=? WHERE observation=? AND state='pending'",(canonical_json(doc),content_digest(doc),state,row['id'])).rowcount==1)
    # Release an old immutable artifact after its last retained pending input.
    # Terminal receipts retain the digest, not a second copy of the artifact.
    current=db.execute('SELECT digest FROM pg_chain_cache_active WHERE scope=? AND source=?',(row['scope'],row['source'])).fetchone()
    if current is None or current[0]!=doc['cache_digest']:
        db.execute("""DELETE FROM pg_chain_cache_artifact WHERE scope=? AND source=? AND digest=?
           AND digest NOT IN(SELECT digest FROM pg_chain_cache_active WHERE scope=? AND source=?)
           AND digest NOT IN(SELECT p.cache_digest FROM pg_chain_preview_attempt p JOIN obs o ON o.id=p.observation
             WHERE o.scope=? AND o.source=? AND p.state='pending' AND o.raw IS NOT NULL AND o.outcome='received')""",
           (row['scope'],row['source'],doc['cache_digest'],row['scope'],row['source'],row['scope'],row['source']))

def projection(db,sb,source):
    if not _table(db,'pg_chain_cache_active'):return None
    selected=_active(db,sb,source)
    if selected is None:return None
    digest,b=selected
    rows=db.execute("""SELECT CASE WHEN p.state='pending' AND (o.raw IS NULL OR o.outcome!='received') THEN 'not_evaluated' ELSE p.state END AS state,count(*) AS n
         FROM pg_chain_preview_attempt p JOIN obs o ON o.id=p.observation WHERE o.scope=? AND o.source=? GROUP BY 1""",(sb,source)).fetchall()
    need(all(r['state'] in STATES|{'not_evaluated'} for r in rows))
    return {'configured':True,'provisional':True,'normalization_authority':False,'taxonomy_authority':False,'semantic_ground_truth_verified':False,
        'cache_digest':digest,'generation':b['generation'],'parser_overlay_id':b['parser_overlay_id'],'chain_count':len(b['entries']),
        'hot_attempts_by_state':{r['state']:r['n'] for r in rows}}
