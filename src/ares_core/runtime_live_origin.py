"""Owner-local source attestation; a receipt is not a device signature or egress grant."""
from dataclasses import dataclass
import re
from .contracts import canonical_json,content_digest,load_json,validate_id,validate_scope
from .domains.rules import token
from . import runtime_delivery_horizon as horizon
POLICY='ares.runtime.live-origin.policy/1.0.0'
RECEIPT='ares.runtime.live-origin.receipt/1.0.0'
CLASSES={'customer_live_local','noncustomer_live_local','synthetic_live_test'}
FIELDS={'format','scope','source','operator_id','runtime_stream_id','generation_id','classification','collector_config_sha256','expires_at_epoch','max_raw_ttl_seconds','local_capture_authorized'}
SCHEMA=(
'''CREATE TABLE IF NOT EXISTS live_origin_policy(scope BLOB NOT NULL,source TEXT NOT NULL,body BLOB NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,revoked INTEGER NOT NULL CHECK(revoked IN (0,1)), PRIMARY KEY(scope,source))''',
'''CREATE TABLE IF NOT EXISTS live_origin_receipt(observation TEXT PRIMARY KEY REFERENCES obs(id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,body BLOB NOT NULL,digest TEXT NOT NULL)''',
'''CREATE TRIGGER IF NOT EXISTS live_origin_no_unattested BEFORE INSERT ON obs
 WHEN EXISTS(SELECT 1 FROM live_origin_policy WHERE scope=NEW.scope AND source=NEW.source)
 AND NOT EXISTS(SELECT 1 FROM live_origin_receipt WHERE observation=NEW.id)
 BEGIN SELECT RAISE(ABORT,'live_origin.binding_required'); END''',)
class OriginError(ValueError):pass

def need(ok,reason):
    if not ok:raise OriginError('live_origin.'+reason)
def digest(x):return type(x) is str and re.fullmatch(r'[a-f0-9]{64}',x) is not None

def _shape(p):
    need(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and validate_scope(p['scope'])==p['scope'] and token(p['source']) and p['classification'] in CLASSES and digest(p['collector_config_sha256']) and p['local_capture_authorized'] is True,'policy_shape')
    for k in ('operator_id','runtime_stream_id','generation_id'):need(validate_id(p[k])==p[k],'policy_shape')
    for k in ('expires_at_epoch','max_raw_ttl_seconds'):need(type(p[k]) is int and 0<p[k]<=2**53-1,'policy_shape')
    return p

def policy_for(db,sb,source):
    exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='live_origin_policy'").fetchone()
    if not exists:return None
    row=db.execute('SELECT body,digest,file_sha,revoked FROM live_origin_policy WHERE scope=? AND source=?',(sb,source)).fetchone()
    if row is None:return None
    p=_shape(load_json(row['body']));need(canonical_json(p)==row['body'] and content_digest(p)==row['digest'] and digest(row['file_sha']) and row['revoked'] in (0,1) and canonical_json(p['scope'])==sb and p['source']==source,'policy_integrity')
    need(db.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='live_origin_no_unattested'").fetchone() is not None,'policy_integrity')
    return p,row['digest'],row['file_sha'],bool(row['revoked'])

def configure(flow,p,*,file_sha,scope,source,operator_id,authorize):
    need(authorize is True and digest(file_sha),'approval_required');p=_shape(p);sb=canonical_json(scope)
    need((p['scope'],p['source'],p['operator_id'],p['runtime_stream_id'])==(scope,source,operator_id,flow.research_stream_id) and p['max_raw_ttl_seconds']<=flow.policy.ttl_seconds,'policy_identity')
    with flow._tx():
        need(horizon.policy_for(flow.db,sb,source) is not None,'v2_required')
        for statement in SCHEMA:flow.db.execute(statement)
        old=policy_for(flow.db,sb,source);cfg_digest=content_digest(p)
        if old is not None:
            need(old[:3]==(p,cfg_digest,file_sha),'policy_conflict');return cfg_digest
        need(flow._now()<p['expires_at_epoch'],'policy_expired')
        need(flow.db.execute('SELECT 1 FROM obs WHERE scope=? AND source=? LIMIT 1',(sb,source)).fetchone() is None,'fresh_source_required')
        need(flow.db.execute('SELECT 1 FROM retirement_rollup WHERE scope=? AND source=? AND retired>0',(sb,source)).fetchone() is None,'fresh_source_required')
        need(flow.db.execute('SELECT 1 FROM live_delivery_epoch WHERE scope=? AND source=? LIMIT 1',(sb,source)).fetchone() is None,'fresh_source_required')
        flow.db.execute('INSERT INTO live_origin_policy VALUES(?,?,?,?,?,0)',(sb,source,canonical_json(p),cfg_digest,file_sha))
        return cfg_digest

def revoke(flow,scope,source,*,operator_id,authorize):
    need(authorize is True,'approval_required');sb=canonical_json(scope)
    with flow._tx():
        cfg=policy_for(flow.db,sb,source);need(cfg is not None and cfg[0]['operator_id']==operator_id,'policy_missing')
        flow.db.execute('UPDATE live_origin_policy SET revoked=1 WHERE scope=? AND source=?',(sb,source))

@dataclass(frozen=True)
class LiveOriginBinding:
    scope:bytes
    source:str
    operator_id:str
    runtime_stream_id:str
    policy_digest:str
    collector_config_sha256:str

def bind(flow,scope,source,operator_id,policy_digest,collector_config_sha256):
    sb=canonical_json(scope)
    with flow._tx():
        cfg=policy_for(flow.db,sb,source)
        if policy_digest is None and collector_config_sha256 is None:
            need(cfg is None,'binding_required');return None
        need(digest(policy_digest) and digest(collector_config_sha256) and cfg is not None,'binding_required')
        b=LiveOriginBinding(sb,source,operator_id,flow.research_stream_id,policy_digest,collector_config_sha256)
        gate_new(flow.db,sb,source,flow.research_stream_id,b,flow._now())
        return b

def gate_new(db,sb,source,stream,binding,now):
    """Inside original intake transaction, only after duplicate/retired readback."""
    cfg=policy_for(db,sb,source)
    if cfg is None:
        need(binding is None,'binding_mismatch');return None
    p,identity,_,revoked=cfg
    need(type(binding) is LiveOriginBinding,'binding_required')
    need((binding.scope,binding.source,binding.operator_id,binding.runtime_stream_id,binding.policy_digest,binding.collector_config_sha256)==(sb,source,p['operator_id'],stream,identity,p['collector_config_sha256']) and p['runtime_stream_id']==stream,'binding_mismatch')
    need(not revoked and now<p['expires_at_epoch'],'policy_inactive')
    return p,identity

def _pin(pin):return {k:pin[k] for k in ('scope','source_id','bundle_id','artifact_digest')}
def record(db,approved,*,observation,upload,position,delivery_time_ms,input_digest,received,expires,pin):
    p,pd=approved
    need(position==0 and type(delivery_time_ms) is int,'v2_required')
    body={'format':RECEIPT,'scope':p['scope'],'source':p['source'],'operator_id':p['operator_id'],'runtime_stream_id':p['runtime_stream_id'],'generation_id':p['generation_id'],'classification':p['classification'],'collector_config_sha256':p['collector_config_sha256'],'policy_digest':pd,'observation_id':observation,'upload_id':upload,'position':position,'delivery_time_ms':delivery_time_ms,'input_digest':input_digest,'received_at_epoch':received,'raw_expiry_epoch':expires,'pin':_pin(pin)}
    # Deferred FK allows receipt before obs; trigger fences older adapters.
    db.execute('INSERT INTO live_origin_receipt VALUES(?,?,?)',(observation,canonical_json(body),content_digest(body)))

def read(flow,scope,source,observation):
    """Exact local retained/hot identity; metadata only, never material permission."""
    sb=canonical_json(scope)
    with flow._tx():
        cfg=policy_for(flow.db,sb,source)
        if cfg is None:return None
        r=flow.db.execute('SELECT p.body,p.digest,o.scope,o.source,o.upload,o.position,o.digest AS input_digest,o.received,o.expires,a.pin,e.birth_ms FROM live_origin_receipt p JOIN obs o ON o.id=p.observation JOIN attempts a ON a.observation=o.id AND a.revision=1 JOIN live_delivery_epoch e ON e.scope=o.scope AND e.source=o.source AND e.upload=o.upload AND e.position=o.position WHERE p.observation=? AND o.scope=? AND o.source=?',(observation,sb,source)).fetchone()
        if r is None:
            need(flow.db.execute('SELECT 1 FROM obs WHERE id=? AND scope=? AND source=?',(observation,sb,source)).fetchone() is None,'receipt_integrity')
            return None
        value=load_json(r['body']);p,pd,_,_=cfg
        expected={'format':RECEIPT,'scope':scope,'source':source,'operator_id':p['operator_id'],'runtime_stream_id':flow.research_stream_id,'generation_id':p['generation_id'],'classification':p['classification'],'collector_config_sha256':p['collector_config_sha256'],'policy_digest':pd,'observation_id':observation,'upload_id':r['upload'],'position':r['position'],'delivery_time_ms':r['birth_ms'],'input_digest':r['input_digest'],'received_at_epoch':r['received'],'raw_expiry_epoch':r['expires'],'pin':_pin(load_json(r['pin']))}
        need(canonical_json(expected)==r['body'] and value==expected and content_digest(expected)==r['digest'],'receipt_integrity')
        return value

def status(flow,scope,source):
    sb=canonical_json(scope)
    with flow._tx():
        cfg=policy_for(flow.db,sb,source)
        count=flow.db.execute('SELECT count(*) FROM live_origin_receipt p JOIN obs o ON o.id=p.observation WHERE o.scope=? AND o.source=?',(sb,source)).fetchone()[0] if cfg else 0
        return {'configured':cfg is not None,'active':cfg is not None and not cfg[3] and flow._now()<cfg[0]['expires_at_epoch'],
                'policy_digest':cfg[1] if cfg else None,'classification':cfg[0]['classification'] if cfg else None,
                'revoked':cfg[3] if cfg else False,'hot_origin_receipts':count,'external_model_authorized':False}
