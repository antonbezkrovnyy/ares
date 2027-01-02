"""F07-owned local retirement of expired official unknown metadata.

Only immutable, bounded PG grants can authorize removal of F07 failure rows;
the original duplicate identity and unknown outcome remain in a typed
tombstone under the existing delivery horizon. No local PG connection.
"""
import os
from pathlib import Path
from .contracts import canonical_json,content_digest,digest_bytes,load_json,validate_id
from .runtime_stand import _read_json,StandError,_need
from .runtime_live_origin import policy_for
from .runtime_retention import _check_output_refs

POLICY='ares.pg.expired-failure-retirement-policy/1'
GRANT='ares.pg.expired-failure-retirement-grant/1'
BATCH='ares.pg.expired-failure-retirement-batch/1'
POLICY_FILE='pg-retirement-policy.json'
GRANT_FILE='pg-retirement-grants.json'
KIND='expired_pg_failure'
MAX_BATCH=128
SCHEMA="""CREATE TABLE IF NOT EXISTS pg_failure_retirement_rollup(
 scope BLOB NOT NULL,source TEXT NOT NULL,retired INTEGER NOT NULL,duplicates INTEGER NOT NULL,
 gc INTEGER NOT NULL,first_received INTEGER NOT NULL,last_received INTEGER NOT NULL,
 PRIMARY KEY(scope,source))"""

def need(ok):_need(ok,'retirement.pg_integrity')
def _digest(x):return isinstance(x,str) and len(x)==64 and all(c in '0123456789abcdef' for c in x)
def _pos(x):return type(x) is int and x>0
def _wire(w):
    need(type(w) is dict and set(w)=={'body','digest'} and content_digest(w['body'])==w['digest'])
    return w['body']

def validate_policy(w):
    b=_wire(w)
    need(type(b) is dict and set(b)=={'format','scope','stream','source','operator_id','binding_digest','origin_policy_digest','expires_at_epoch','max_batch',
         'expired_raw_only','preserve_official_unknown','retain_pg_facts','approved'} and b['format']==POLICY and
         all(b[k] is True for k in ('expired_raw_only','preserve_official_unknown','retain_pg_facts','approved')) and
         _pos(b['expires_at_epoch']) and _pos(b['max_batch']) and b['max_batch']<=MAX_BATCH and
         _digest(b['binding_digest']) and _digest(b['origin_policy_digest']))
    return b

def validate_batch(w):
    b=_wire(w)
    need(type(b) is dict and set(b)=={'format','policy_digest','binding_digest','watermark','grants'} and b['format']==BATCH and
         _digest(b['policy_digest']) and _digest(b['binding_digest']) and _pos(b['watermark']) and
         type(b['grants']) is list and 0<len(b['grants'])<=MAX_BATCH)
    seen=set()
    for entry in b['grants']:
        g=_wire(entry)
        need(type(g) is dict and set(g)=={'format','policy_digest','sequence','observation','attempt','source_digest','disposition','feedback_id','feedback_digest',
             'input_digest','origin_digest','manifest_pin','diagnostics_digest','matches_digest','preview_digest','expires_at_epoch','terminal_parser_state',
             'official_outcome','material_needed','raw_persisted_here'} and
             g['format']==GRANT and g['policy_digest']==b['policy_digest'] and _pos(g['sequence']) and g['sequence']<=b['watermark'] and
             g['sequence'] not in seen and g['attempt']==1 and _pos(g['expires_at_epoch']) and g['official_outcome']=='unknown_format' and
             g['material_needed'] is False and g['raw_persisted_here'] is False and
             g['disposition'] in ('queued','expired','parser_preview_known','material_unavailable') and
             g['terminal_parser_state'] in ('expired','blocked','staged','reused_lexical','no_parser_task') and
             all(_digest(g[k]) for k in ('source_digest','feedback_digest','input_digest','origin_digest','diagnostics_digest','matches_digest')) and
             (g['preview_digest'] is None or _digest(g['preview_digest'])))
        validate_id(g['observation']);validate_id(g['feedback_id']);seen.add(g['sequence'])
    return b


def apply_grants(ingress,retirement,*,limit):
    """Call only from the actual F07 horizon maintenance under owner lock."""
    root=Path(ingress.root);flow=ingress.flow
    if not os.path.lexists(root/POLICY_FILE) or not os.path.lexists(root/GRANT_FILE):return 0
    # Invalid/missing grants never authorize retirement. The following
    # database transaction has no external or PG dependency.
    try:
        marker=_read_json(root/'postgres-control.json',32*1024,private=True)
        pw=_read_json(root/POLICY_FILE,32*1024,private=True);p=validate_policy(pw)
        bw=_read_json(root/GRANT_FILE,1024*1024,private=True);b=validate_batch(bw)
        need(p['binding_digest']==b['binding_digest']==content_digest(marker) and b['policy_digest']==pw['digest'] and
             p['origin_policy_digest']==marker['origin_policy_digest'] and
             (p['scope'],p['stream'],p['source'],p['operator_id'])==(ingress.scope,ingress.stream_id,ingress.source,ingress.operator_id) and
             p['expires_at_epoch']==marker['expires_at_epoch'])
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return 0
    sb=canonical_json(ingress.scope);source=ingress.source;at=flow._now()
    if at>=p['expires_at_epoch']:return 0
    need((retirement.scope,retirement.source,retirement.operator_id)==(p['scope'],source,p['operator_id']))
    with flow._tx():
        cfg=policy_for(flow.db,sb,source)
        if cfg is None or cfg[3] or cfg[1]!=p['origin_policy_digest'] or at>=cfg[0]['expires_at_epoch']:return 0
        # The existing raw policy owns expiry. Never drop before that boundary.
        flow._expire(at)
        _check_output_refs(flow.db,sb,source)
        count=flow.db.execute('SELECT count(*) FROM retired_delivery WHERE installation=?',(ingress.scope['installation_id'],)).fetchone()[0]
        need(count<=retirement.max_tombstones)
        available=min(limit,p['max_batch'],retirement.max_tombstones-count)
        if available<=0:return 0
        flow.db.execute(SCHEMA)
        retired=0
        for entry in b['grants']:
            if retired>=available:break
            g=entry['body'];oid=g['observation']
            row=flow.db.execute("""SELECT o.*,a.pin,a.diagnostics,a.matches,a.completed,a.operation,a.outcome AS attempt_outcome,a.event,j.seq,l.digest AS origin_digest
                 FROM obs o JOIN attempts a ON a.observation=o.id AND a.revision=1
                 JOIN research_failures j ON j.observation=o.id AND j.revision=1
                 JOIN live_origin_receipt l ON l.observation=o.id
                 WHERE o.scope=? AND o.source=? AND o.id=?""",(sb,source,oid)).fetchone()
            if row is None:continue # exact replay after local deletion is harmless
            if (row['outcome']!='unknown_format' or row['attempt_outcome']!='unknown_format' or row['active_attempt']!=1 or
                row['raw'] is not None or row['expires']>at or row['availability'] not in ('expired','evicted') or
                row['completed'] is None or row['completed']>at-retirement.min_completed_age_seconds or row['operation']!='intake' or row['event'] is not None):
                continue
            if flow.db.execute('SELECT 1 FROM attempts WHERE observation=? AND revision<>1',(oid,)).fetchone() or flow.db.execute('SELECT 1 FROM outputs x,json_each(x.refs) t WHERE x.scope=? AND x.source=? AND json_extract(t.value,\'$[0]\')=?',(sb,source,oid)).fetchone():continue
            from .runtime_parser_overlay import _attempt
            preview=_attempt(flow.db,oid)
            need((row['seq'],row['digest'],row['origin_digest'],row['expires'],load_json(row['pin']),digest_bytes(row['diagnostics']),digest_bytes(row['matches']),
                  content_digest(preview) if preview is not None else None)==
                 (g['sequence'],g['input_digest'],g['origin_digest'],g['expires_at_epoch'],g['manifest_pin'],g['diagnostics_digest'],g['matches_digest'],g['preview_digest']))
            receipt=flow._describe(oid);need(receipt['outcome']=='unknown_format' and receipt['attempt']==1)
            receipt.update(retirement_kind=KIND,retirement_grant_digest=entry['digest'])
            from .runtime_pg_chain_cache import _attempt as chain_attempt
            chain=chain_attempt(flow.db,oid)
            if chain is not None:receipt['provisional_chain_stage']=chain
            flow.db.execute('INSERT INTO retired_delivery VALUES(?,?,?,?,?,?,?,?,?)',(row['installation'],sb,source,row['upload'],row['position'],row['digest'],oid,canonical_json(receipt),row['duplicates']))
            flow.db.execute("""INSERT INTO pg_failure_retirement_rollup VALUES(?,?,?,?,0,?,?) ON CONFLICT(scope,source) DO UPDATE SET
               retired=retired+1,duplicates=duplicates+excluded.duplicates,first_received=min(first_received,excluded.first_received),last_received=max(last_received,excluded.last_received)""",
               (sb,source,1,row['duplicates'],row['received'],row['received']))
            # The PG receipt already contains the durable scanner disposition and
            # K06 feedback; delete this exact local journal row before its FK.
            need(flow.db.execute('DELETE FROM research_failures WHERE seq=? AND observation=? AND revision=1',(g['sequence'],oid)).rowcount==1)
            need(flow.db.execute('DELETE FROM attempts WHERE observation=? AND revision=1',(oid,)).rowcount==1)
            need(flow.db.execute('DELETE FROM obs WHERE id=?',(oid,)).rowcount==1)
            retired+=1
        return retired
