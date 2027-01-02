"""Read-only local live-family aggregate projection; no RAW, identifiers, or key file."""
from .contracts import canonical_json,content_digest,load_json,MAX_INT
from . import runtime_live_origin as origin
from .stand_live_family import _policy_shape,COUNTERS

def _table(db,name):
    return db.execute('SELECT 1 FROM sqlite_master WHERE type=? AND name=?',('table',name)).fetchone() is not None

def _need(ok):
    if not ok:raise ValueError('live_family.metadata_integrity')

def projection(runtime,state,scope,source,operator,at):
    sb=canonical_json(scope);key=(sb.decode(),source,operator)
    cfg=origin.policy_for(runtime,sb,source)
    if cfg is None:
        _need(not _table(state,'stand_live_family_policy') or state.execute('SELECT 1 FROM stand_live_family_policy WHERE scope=? AND source=? AND operator_id=?',key).fetchone() is None)
        return None
    p,pd,_,revoked=cfg
    stream=runtime.execute('SELECT id FROM research_stream').fetchone()[0]
    _need(p['operator_id']==operator and p['runtime_stream_id']==stream)
    hot=runtime.execute('SELECT count(*) FROM live_origin_receipt r JOIN obs o ON o.id=r.observation WHERE o.scope=? AND o.source=?',(sb,source)).fetchone()[0]
    observed=runtime.execute('SELECT count(*) FROM obs WHERE scope=? AND source=?',(sb,source)).fetchone()[0]
    _need(hot==observed)
    source_active=not revoked and at<p['expires_at_epoch']
    result={'available':True,'source_classification':p['classification'],'source_authority_recorded_active':source_active,
            'hot_attested_observations':hot,'family_configured':False,'family_authority_recorded_active':False,
            'hmac_key':'not_probed','external_model_authorized':False}
    table=_table(state,'stand_live_family_policy')
    if not table:return result
    row=state.execute('SELECT * FROM stand_live_family_policy WHERE scope=? AND source=? AND operator_id=?',key).fetchone()
    if row is None:return result
    identity={'scope':scope,'source':source,'operator_id':operator}
    doc=_policy_shape(load_json(row['body']),identity,stream);counts=load_json(row['counters'])
    _need(content_digest(doc)==row['digest'] and doc['origin_policy_digest']==pd
          and doc['expires_at_epoch']<=p['expires_at_epoch'] and row['revoked'] in (0,1)
          and origin.digest(row['file_sha']) and origin.digest(row['key_digest'])
          and type(row['cursor']) is int and row['cursor']>=0
          and type(counts) is dict and set(counts)==set(COUNTERS)
          and all(type(v) is int and 0<=v<=MAX_INT for v in counts.values()))
    groups=state.execute('SELECT count(*),coalesce(sum(occurrences),0) FROM stand_live_family_group WHERE scope=? AND source=? AND operator_id=?',key).fetchone()
    refs=state.execute('SELECT count(*),coalesce(sum(expires>?),0) FROM stand_live_family_sample WHERE scope=? AND source=? AND operator_id=?',(at,*key)).fetchone()
    _need(groups[0]<=doc['max_families'] and groups[1]==counts['classified']
          and counts['scanned']<=doc['max_decisions'] and refs[0]<=doc['max_total_refs'] and refs[1]<=refs[0])
    result.update(family_configured=True,family_authority_recorded_active=source_active and not row['revoked'] and at<doc['expires_at_epoch'],
                  counts=counts,family_count=groups[0],stored_refs=refs[0],refs_within_deadline_not_availability=refs[1],
                  decision_capacity_reached=counts['scanned']>=doc['max_decisions'])
    return result
