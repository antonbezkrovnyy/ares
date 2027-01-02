"""Owner-exported parser preview IR in F07; never a normalized F05 bundle."""
from __future__ import annotations
from .contracts import canonical_json,content_digest,load_json,validate_id
class OverlayError(ValueError): pass
def need(ok):
    if not ok: raise OverlayError('parser_overlay.integrity')
def _table(db,name):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone() is not None
SCHEMA=(
"""CREATE TABLE IF NOT EXISTS parser_preview_artifact(scope BLOB NOT NULL,source TEXT NOT NULL,overlay_id TEXT NOT NULL,body BLOB NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,source,overlay_id))""",
"""CREATE TABLE IF NOT EXISTS parser_preview_active(scope BLOB NOT NULL,source TEXT NOT NULL,overlay_id TEXT NOT NULL,PRIMARY KEY(scope,source))""",
"""CREATE TABLE IF NOT EXISTS parser_preview_operation(scope BLOB NOT NULL,source TEXT NOT NULL,operation TEXT NOT NULL,body BLOB NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,source,operation))""",
"""CREATE TABLE IF NOT EXISTS parser_preview_attempt(observation TEXT PRIMARY KEY REFERENCES obs(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,body BLOB NOT NULL,digest TEXT NOT NULL,state TEXT NOT NULL)""",
"""CREATE TRIGGER IF NOT EXISTS parser_preview_intake_fence BEFORE INSERT ON obs WHEN EXISTS(SELECT 1 FROM parser_preview_active WHERE scope=NEW.scope AND source=NEW.source) AND NOT EXISTS(SELECT 1 FROM parser_preview_attempt WHERE observation=NEW.id) BEGIN SELECT RAISE(ABORT,'parser_overlay.binding_required'); END""",
"""CREATE TRIGGER IF NOT EXISTS parser_preview_completion_fence BEFORE UPDATE OF outcome ON attempts WHEN OLD.revision=1 AND NEW.outcome NOT IN ('received','lost','invalid') AND EXISTS(SELECT 1 FROM parser_preview_attempt WHERE observation=OLD.observation AND state='pending') BEGIN SELECT RAISE(ABORT,'parser_overlay.preview_required'); END""",
)
PIN_FIELDS=set('format baseline_pin scope source_id previous_overlay_id rules_digest artifact_digest overlay_id'.split())
def _record(db,sb,source,overlay_id):
    r=db.execute('SELECT body,digest FROM parser_preview_artifact WHERE scope=? AND source=? AND overlay_id=?',(sb,source,overlay_id)).fetchone();need(r is not None)
    doc=load_json(r['body']);pin=doc['pin'];art=doc['artifact']
    need(set(doc) in ({'pin','artifact'},{'pin','artifact','provisional'}) and ('provisional' not in doc or doc['provisional'] is True) and canonical_json(doc)==r['body'] and content_digest(doc)==r['digest'])
    need(set(pin)==PIN_FIELDS and pin['format']=='ares.local.parser-overlay.pin/1.0.0' and pin['overlay_id']==overlay_id and canonical_json(pin['scope'])==sb and pin['source_id']==source and content_digest({k:v for k,v in pin.items() if k!='overlay_id'})==overlay_id)
    need(pin['artifact_digest']==art['artifact_digest'] and pin['rules_digest']==art['rules_digest'])
    return doc
def active(db,sb,source):
    if not _table(db,'parser_preview_active'): return None
    r=db.execute('SELECT overlay_id FROM parser_preview_active WHERE scope=? AND source=?',(sb,source)).fetchone()
    return _record(db,sb,source,r[0]) if r else None
def export_active(stand,*,expected_overlay_id,operation_id,authorize,authorize_provisional=False):
    """Owner-only explicit copy of a verified active ParserRound, then F07 CAS."""
    from .runtime_stand import RuntimeStand,HORIZON_FORMAT
    from .f07_pilot import RustRuntime
    need(authorize is True and type(stand) is RuntimeStand and stand._lock_fd is not None and stand.format==HORIZON_FORMAT)
    stand.session.require_role('owner');stand.session.authorize('parser.overlay.export');validate_id(operation_id)
    from .stand_parser_round import ParserRound
    from .stand_research import StandResearch
    service=ParserRound(stand);pin=service.active_parser_pin();record=service._overlay(pin)
    need(pin['previous_overlay_id'] is not None and record['proof']['passed'] is True and pin['baseline_pin']==stand.active_pin())
    provisional=bool(record.get('provisional_rules'))
    need(not provisional or authorize_provisional is True)
    if record['closure']:
        with StandResearch(stand,existing_knowledge=True) as svc:service._prior(pin,svc)
    doc={'pin':pin,'artifact':record['artifact'],**({'provisional':True} if provisional else {})}
    need(RustRuntime(stand.runtime.binary,isolated_environment=True)._call('parse-preview',doc['artifact'],[])==[])
    flow=stand.flow;sb=canonical_json(stand.scope);source=stand.source
    receipt={'expected_overlay_id':expected_overlay_id,'pin':pin}
    with flow._tx():
        for stmt in SCHEMA:flow.db.execute(stmt)
        prior=flow.db.execute('SELECT body,digest FROM parser_preview_operation WHERE scope=? AND source=? AND operation=?',(sb,source,operation_id)).fetchone()
        if prior:
            need(load_json(prior['body'])==receipt and content_digest(receipt)==prior['digest']);return receipt
        old=active(flow.db,sb,source)
        need((old['pin']['overlay_id'] if old else None)==expected_overlay_id)
        if old:need(pin['previous_overlay_id']==old['pin']['overlay_id'])
        old_record=flow.db.execute('SELECT 1 FROM parser_preview_artifact WHERE scope=? AND source=? AND overlay_id=?',(sb,source,pin['overlay_id'])).fetchone()
        if old_record:need(_record(flow.db,sb,source,pin['overlay_id'])==doc)
        else:flow.db.execute('INSERT INTO parser_preview_artifact VALUES(?,?,?,?,?)',(sb,source,pin['overlay_id'],canonical_json(doc),content_digest(doc)))
        flow.db.execute('INSERT INTO parser_preview_active VALUES(?,?,?) ON CONFLICT(scope,source) DO UPDATE SET overlay_id=excluded.overlay_id',(sb,source,pin['overlay_id']))
        flow.db.execute('INSERT INTO parser_preview_operation VALUES(?,?,?,?,?)',(sb,source,operation_id,canonical_json(receipt),content_digest(receipt)))
    return receipt
STATES={'pending','baseline_mismatch','not_retained','unique_match','unknown_format','ambiguous_parser','parser_error','preview_failed'}
def bind(db,sb,source,observation,pin,retained):
    selected=active(db,sb,source)
    if selected is None:return
    pp=selected['pin'];state='pending' if retained and pp['baseline_pin']==pin else 'baseline_mismatch' if pp['baseline_pin']!=pin else 'not_retained'
    doc={'overlay_id':pp['overlay_id'],'artifact_digest':pp['artifact_digest'],'baseline_pin':pin,'state':state,'present_captures':None,'missing_captures':None,'matched_parser':None}
    db.execute('INSERT INTO parser_preview_attempt VALUES(?,?,?,?)',(observation,canonical_json(doc),content_digest(doc),state))
    from .runtime_pg_chain_cache import bind as bind_chain
    bind_chain(db,sb,source,observation,pin,retained,pp['overlay_id'])
def _attempt(db,observation):
    if not _table(db,'parser_preview_attempt'):return None
    r=db.execute('SELECT body,digest,state FROM parser_preview_attempt WHERE observation=?',(observation,)).fetchone()
    if r is None:return None
    d=load_json(r['body']);need(set(d) in ({'overlay_id','artifact_digest','baseline_pin','state','present_captures','missing_captures'},{'overlay_id','artifact_digest','baseline_pin','state','present_captures','missing_captures','matched_parser'}) and canonical_json(d)==r['body'] and content_digest(d)==r['digest'] and d['state']==r['state'] and d['state'] in STATES)
    if d['state']=='unique_match':need(all(type(d[k]) is int and d[k]>=0 for k in ('present_captures','missing_captures')))
    else:need(d['present_captures'] is None and d['missing_captures'] is None)
    if 'matched_parser' in d:
        if d['state']=='unique_match':
            from .domains.rules import reference_shape
            reference_shape(d['matched_parser'])
        else:need(d['matched_parser'] is None)
    return d
def observe(db,row,pin,binary):
    from .f07_pilot import RustRuntime
    doc=_attempt(db,row['id'])
    if doc is None or doc['state']!='pending':return
    need(binary is not None and doc['baseline_pin']==pin)
    selected=_record(db,row['scope'],row['source'],doc['overlay_id'])
    need(selected['pin']['artifact_digest']==doc['artifact_digest'] and selected['pin']['baseline_pin']==pin)
    v=None
    try:
        got=RustRuntime(binary,isolated_environment=True)._call('parse-preview',selected['artifact'],[{'scope':load_json(row['scope']),'source':row['source'],'observation_id':row['id'],'raw':row['raw'].decode('utf-8')}])
        need(type(got) is list and len(got)==1 and type(got[0]) is dict)
        v=got[0];state=v['outcome'];need(state in ('unique_match','unknown_format','ambiguous_parser','parser_error'))
        if state=='unique_match':
            need(set(v)=={'outcome','matched_parsers','diagnostics','parser','capture_schema','captures'} and type(v['captures']) is dict and v['matched_parsers']==[v['parser']])
            caps=list(v['captures'].values());need(all(type(c) is dict and (c.get('state')=='present' and set(c)=={'state','path','value'} or c.get('state')=='missing' and set(c)=={'state','path'}) for c in caps))
            from .domains.rules import reference_shape
            reference_shape(v['parser'])
            doc.update(present_captures=sum(c['state']=='present' for c in caps),missing_captures=sum(c['state']=='missing' for c in caps),matched_parser=v['parser'])
        else:need(set(v)=={'outcome','matched_parsers','diagnostics','captures'} and v['captures'] is None)
    except Exception:state='preview_failed';v=None
    from .runtime_pg_chain_cache import observe as observe_chain
    observe_chain(db,row,pin,binary,doc['overlay_id'],v)
    doc['state']=state
    need(db.execute("UPDATE parser_preview_attempt SET body=?,digest=?,state=? WHERE observation=? AND state='pending'",(canonical_json(doc),content_digest(doc),state,row['id'])).rowcount==1)
def projection(db,sb,source):
    selected=active(db,sb,source)
    if selected is None:return None
    rows=db.execute("SELECT CASE WHEN p.state='pending' AND (o.raw IS NULL OR o.outcome!='received') THEN 'not_evaluated' ELSE p.state END AS state,count(*) AS n FROM parser_preview_attempt p JOIN obs o ON o.id=p.observation WHERE o.scope=? AND o.source=? GROUP BY 1",(sb,source)).fetchall()
    need(all(r['state'] in STATES|{'not_evaluated'} for r in rows))
    return {'configured':True,'parser_only':True,'normalization_authority':False,'provisional':selected.get('provisional',False),'overlay_id':selected['pin']['overlay_id'],'hot_attempts_by_state':{r['state']:r['n'] for r in rows}}
def main(argv=None):
    import argparse
    from pathlib import Path
    from .runtime_stand import RuntimeStand
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('--root',type=Path,required=True);p.add_argument('--runtime',type=Path)
    sub=p.add_subparsers(dest='command',required=True);sub.add_parser('status');q=sub.add_parser('export');q.add_argument('--expected-overlay-id',required=True);q.add_argument('--operation-id',required=True);q.add_argument('--approve-runtime-parser-overlay',action='store_true');a=p.parse_args(argv)
    try:
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
            if a.command=='export':result=export_active(stand,expected_overlay_id=None if a.expected_overlay_id=='none' else a.expected_overlay_id,operation_id=a.operation_id,authorize=a.approve_runtime_parser_overlay)
            else:
                with stand.flow._tx():result=projection(stand.flow.db,canonical_json(stand.scope),stand.source) or {'configured':False,'parser_only':True,'normalization_authority':False}
        print(canonical_json(result).decode());return 0
    except Exception:print('{"error":"parser_overlay.failed_closed"}');return 1
if __name__=='__main__':raise SystemExit(main())
