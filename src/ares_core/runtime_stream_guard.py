"""Owner-approved native stream mode and same-F07-transaction quarantine.

No RAW, provider or owner-state access here. The config marker fences the
previous supported stand launchers; the SQLite binding independently fences
every new RuntimeFlow evaluator. No implicit downgrade/unquarantine.
"""
from __future__ import annotations
from uuid import uuid4
from .contracts import canonical_json,content_digest,load_json,validate_id,validate_scope
from .domains.rules import token
from .runtime_stream import StreamPolicy

FORMAT='ares.runtime.stream-policy/1'
MODE='ares.runtime.stream-mode/1'
QUARANTINE='ares.runtime.stream-quarantine/1'
SCHEMA="""
CREATE TABLE IF NOT EXISTS runtime_stream_mode(
 scope BLOB NOT NULL,source TEXT NOT NULL,body BLOB NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,source));
CREATE TABLE IF NOT EXISTS runtime_stream_quarantine(
 scope BLOB NOT NULL,source TEXT NOT NULL,body BLOB NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,source));
"""


class StreamGuardError(ValueError):pass


def need(ok,code):
    if not ok:raise StreamGuardError(code)


def digest(s):
    return type(s) is str and len(s)==64 and all(c in '0123456789abcdef' for c in s)


def validate_policy(d):
    need(type(d) is dict and set(d)=={'format','scope','source','operator_id','runtime_sha256','policy'}
         and d['format']==FORMAT and token(d['source']) and digest(d['runtime_sha256']),
         'runtime.stream_policy_shape')
    try:
        validate_scope(d['scope']);validate_id(d['operator_id'])
        q=d['policy'];need(type(q) is dict and set(q)=={'max_cached_bundles','idle_ms','request_ms','shutdown_ms','max_requests_per_child'}
                           and all(type(x) is int and x>0 for x in q.values()),'runtime.stream_policy_shape')
        stream_policy(d)
    except (ValueError,TypeError,RuntimeError,OverflowError):raise StreamGuardError('runtime.stream_policy_shape') from None
    return d


def stream_policy(d):
    q=d['policy']
    return StreamPolicy(q['max_cached_bundles'],q['idle_ms']/1000,q['request_ms']/1000,
                        q['shutdown_ms']/1000,q['max_requests_per_child'])


def validate_marker(m):
    need(type(m) is dict and set(m)=={'format','policy','policy_sha256','stream_id'}
         and m['format']==MODE and digest(m['policy_sha256']),'runtime.stream_mode_integrity')
    validate_policy(m['policy'])
    try:validate_id(m['stream_id'])
    except ValueError:raise StreamGuardError('runtime.stream_mode_integrity') from None
    return m


def table(db,name):
    return db.execute('SELECT 1 FROM sqlite_master WHERE type=? AND name=?',('table',name)).fetchone() is not None


def _read(db,name,sb,source):
    need(name in {'runtime_stream_mode','runtime_stream_quarantine'},'runtime.stream_mode_integrity')
    if not table(db,name):return None
    r=db.execute('SELECT body,digest FROM '+name+' WHERE scope=? AND source=?',(sb,source)).fetchone()
    if r is None:return None
    try:
        d=load_json(r[0]);p=d['policy'] if name=='runtime_stream_mode' else d
        need(content_digest(d)==r[1] and canonical_json(p['scope'])==sb and p['source']==source,
             'runtime.stream_mode_integrity')
        return d,r[1]
    except (ValueError,TypeError,KeyError):raise StreamGuardError('runtime.stream_mode_integrity') from None


def mode(db,sb,source):
    r=_read(db,'runtime_stream_mode',sb,source)
    if r is not None:validate_marker(r[0])
    return r


def verify_mode(db,marker,sb,source,*,allow_unconfigured=False):
    r=mode(db,sb,source)
    if marker is None:
        need(r is None,'runtime.stream_mode_required')
    else:
        p=validate_marker(marker)['policy']
        need(canonical_json(p['scope'])==sb and p['source']==source,'runtime.stream_mode_mismatch')
        need(db.execute('SELECT id FROM research_stream').fetchone()[0]==marker['stream_id'],'runtime.stream_mode_mismatch')
        need((r is None and allow_unconfigured) or (r is not None and r[0]==marker),'runtime.stream_mode_mismatch')
    return r


def verify_open(db,marker,*,allow_unconfigured=False):
    modes=db.execute('SELECT count(*) FROM runtime_stream_mode').fetchone()[0] if table(db,'runtime_stream_mode') else 0
    quarantines=db.execute('SELECT count(*) FROM runtime_stream_quarantine').fetchone()[0] if table(db,'runtime_stream_quarantine') else 0
    if marker is None:
        need(modes==0 and quarantines==0,'runtime.stream_mode_required')
        return
    p=validate_marker(marker)['policy']
    need(modes<=1 and (modes==1 or allow_unconfigured),'runtime.stream_mode_mismatch')
    verify_mode(db,marker,canonical_json(p['scope']),p['source'],allow_unconfigured=allow_unconfigured)
    need(quarantines<=modes,'runtime.stream_mode_integrity')
    if quarantines:need(quarantine(db,canonical_json(p['scope']),p['source']) is not None,'runtime.stream_quarantine_integrity')


def configure(flow,marker,*,apply=True):
    """Only explicit owner CLI after durable config marker; repeat same policy."""
    d=validate_marker(marker);p=d['policy'];sb=canonical_json(p['scope']);source=p['source']
    with flow._tx():
        verify_open(flow.db,marker,allow_unconfigured=True)
        old=mode(flow.db,sb,source)
        need(old is None or old[0]==d,'runtime.stream_mode_conflict')
        need(old is not None or not _read(flow.db,'runtime_stream_quarantine',sb,source),'runtime.stream_mode_integrity')
        if apply and old is None:
            flow.db.execute('INSERT INTO runtime_stream_mode VALUES(?,?,?,?)',(sb,source,canonical_json(d),content_digest(d)))
    return {'configured':True,'policy_digest':content_digest(d)}


def quarantine(db,sb,source):
    r=_read(db,'runtime_stream_quarantine',sb,source)
    if r is None:return None
    d,h=r
    legacy_fields={'format','scope','source','stream_id','binary_sha256','pin',
        'observation_id','attempt','reason','created_at_epoch','mode_digest'}
    need(type(d) is dict and set(d) in (legacy_fields,legacy_fields|{'incident_id'}) and d['format']==QUARANTINE
        and digest(d['binary_sha256']) and digest(d['mode_digest']) and d['reason']=='runtime.stream_protocol'
        and type(d['attempt']) is int and d['attempt']>=1 and type(d['created_at_epoch']) is int
        and type(d['pin']) is dict and d['pin'].get('scope')==d['scope'] and d['pin'].get('source_id')==source
        and digest(d['pin'].get('bundle_id')) and digest(d['pin'].get('artifact_digest')),
        'runtime.stream_quarantine_integrity')
    try:
        validate_id(d['stream_id']);validate_id(d['observation_id'])
        if 'incident_id' in d:validate_id(d['incident_id'])
    except ValueError:raise StreamGuardError('runtime.stream_quarantine_integrity') from None
    m=mode(db,sb,source)
    need(m is not None and m[1]==d['mode_digest'] and m[0]['policy']['runtime_sha256']==d['binary_sha256'],
         'runtime.stream_quarantine_integrity')
    stream=db.execute('SELECT id FROM research_stream').fetchone()
    need(stream is not None and stream[0]==d['stream_id'],'runtime.stream_quarantine_integrity')
    return r


def record(flow,marker,row,pin):
    """Caller owns the actual F07 BEGIN IMMEDIATE; commit before raising busy."""
    sb=row['scope'];source=row['source']
    m=verify_mode(flow.db,marker,sb,source)
    need(m is not None and flow.db.in_transaction,'runtime.stream_mode_integrity')
    need(quarantine(flow.db,sb,source) is None,'runtime.stream_quarantine_integrity')
    d={'format':QUARANTINE,'scope':load_json(sb),'source':source,'stream_id':flow.research_stream_id,
       'binary_sha256':marker['policy']['runtime_sha256'],'pin':pin,'observation_id':row['id'],
       'attempt':row['active_attempt'],'reason':'runtime.stream_protocol','created_at_epoch':flow._now(),
       'mode_digest':m[1],'incident_id':str(uuid4())}
    flow.db.execute('INSERT INTO runtime_stream_quarantine VALUES(?,?,?,?)',
                    (sb,source,canonical_json(d),content_digest(d)))


def status(db,sb,source):
    m=mode(db,sb,source)
    q=quarantine(db,sb,source)
    if m is None:return {'mode':'cold','quarantined':False}
    return {'mode':'prepared_stream','policy_digest':m[1],'quarantined':q is not None,
            'quarantine_digest':q[1] if q else None,'reason':q[0]['reason'] if q else None,
            'created_at_epoch':q[0]['created_at_epoch'] if q else None}
