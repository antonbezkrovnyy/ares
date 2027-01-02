"""Opt-in scoped terminal COMPLETE retirement. No tombstone expiry in v1."""
from dataclasses import dataclass
from .contracts import canonical_json, load_json, validate_scope, validate_id
from .domains.rules import token
FORMAT = 'ares.runtime.retirement/1'
DISPOSITION = 'discard_unexported_complete'
MAX_INT = 9007199254740991

def need(ok, code):
    if not ok: raise ValueError(code)

@dataclass(frozen=True)
class RetirementPolicy:
    scope: dict
    source: str
    operator_id: str
    min_completed_age_seconds: int
    max_tombstones: int
    output_disposition: str = DISPOSITION
    def __post_init__(self):
        need(validate_scope(self.scope)==self.scope and token(self.source),'retirement.scope')
        validate_id(self.operator_id)
        need(all(type(v) is int and 0<v<=MAX_INT for v in (self.min_completed_age_seconds,self.max_tombstones)), 'retirement.capacity')
        need(self.output_disposition==DISPOSITION,'retirement.output_disposition')
    def body(self):
        return {'format':FORMAT,'scope':self.scope,'source':self.source,'operator_id':self.operator_id,
            'min_completed_age_seconds':self.min_completed_age_seconds,'max_tombstones':self.max_tombstones,
            'output_disposition':self.output_disposition}
    @classmethod
    def parse(cls, body):
        need(type(body) is dict and set(body)=={'format','scope','source','operator_id','min_completed_age_seconds','max_tombstones','output_disposition'} and body['format']==FORMAT,'retirement.policy_shape')
        return cls(**{k:v for k,v in body.items() if k!='format'})

SCHEMA = '''
CREATE TABLE IF NOT EXISTS retirement_policy (scope BLOB NOT NULL,source TEXT NOT NULL,body BLOB NOT NULL,PRIMARY KEY(scope,source));
CREATE TABLE IF NOT EXISTS retirement_installation_limits(installation TEXT PRIMARY KEY,max_tombstones INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS retired_delivery (installation TEXT NOT NULL,scope BLOB NOT NULL,source TEXT NOT NULL,upload TEXT NOT NULL,position INTEGER NOT NULL,
 digest TEXT NOT NULL,observation TEXT NOT NULL UNIQUE,body BLOB NOT NULL,duplicates INTEGER NOT NULL,
 PRIMARY KEY(scope,source,upload,position));
CREATE INDEX IF NOT EXISTS retired_installation ON retired_delivery(installation);
CREATE TABLE IF NOT EXISTS retirement_rollup (scope BLOB NOT NULL,source TEXT NOT NULL,retired INTEGER NOT NULL,duplicates INTEGER NOT NULL,
 first_received INTEGER NOT NULL,last_received INTEGER NOT NULL,PRIMARY KEY(scope,source));
-- A stale generic F07 adapter cannot create a fresh observation for a retired ID.
CREATE TRIGGER IF NOT EXISTS retirement_no_reintake BEFORE INSERT ON obs
 WHEN EXISTS(SELECT 1 FROM retired_delivery WHERE scope=NEW.scope AND source=NEW.source AND upload=NEW.upload AND position=NEW.position)
 BEGIN SELECT RAISE(ABORT,'retirement.legacy_adapter'); END;
'''

def lookup_retired(db,sb,source,upload,position,digest):
    row=db.execute('SELECT digest,body,duplicates,observation FROM retired_delivery WHERE scope=? AND source=? AND upload=? AND position=?',(sb,source,upload,position)).fetchone()
    if row is None:return None
    if row['digest']!=digest:raise ValueError('delivery_identity_conflict')
    body=load_json(row['body'])
    failure=body.get('retirement_kind')=='expired_pg_failure'
    need(body['scope']==load_json(sb) and body['source']==source and body['outcome']==('unknown_format' if failure else 'complete') and body['attempt']==1 and body['observation_id']==row['observation'],'retirement.receipt_integrity')
    if failure:
        g=body.get('retirement_grant_digest')
        need(isinstance(g,str) and len(g)==64 and all(c in '0123456789abcdef' for c in g),'retirement.receipt_integrity')
    db.execute('UPDATE retired_delivery SET duplicates=duplicates+1 WHERE scope=? AND source=? AND upload=? AND position=?',(sb,source,upload,position))
    rollup='pg_failure_retirement_rollup' if failure else 'retirement_rollup'
    need(db.execute('UPDATE '+rollup+' SET duplicates=duplicates+1 WHERE scope=? AND source=?',(sb,source)).rowcount==1,'retirement.rollup_integrity')
    return {**body,'duplicates':row['duplicates']+1}

def status(db,sb,source):
    p=db.execute('SELECT body FROM retirement_policy WHERE scope=? AND source=?',(sb,source)).fetchone()
    if p is None:return None
    policy=RetirementPolicy.parse(load_json(p[0]));r=db.execute('SELECT retired,duplicates,first_received,last_received FROM retirement_rollup WHERE scope=? AND source=?',(sb,source)).fetchone()
    n=db.execute('SELECT count(*) FROM retired_delivery WHERE scope=? AND source=?',(sb,source)).fetchone()[0]
    total=db.execute('SELECT count(*) FROM retired_delivery WHERE installation=?',(policy.scope['installation_id'],)).fetchone()[0]
    horizon=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='live_delivery_policy'").fetchone()
    horizon=horizon and db.execute("SELECT gc_count FROM live_delivery_policy WHERE scope=? AND source=?",(sb,source)).fetchone()
    gc=horizon[0] if horizon else 0
    failure_table=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pg_failure_retirement_rollup'").fetchone()
    failure=db.execute('SELECT * FROM pg_failure_retirement_rollup WHERE scope=? AND source=?',(sb,source)).fetchone() if failure_table else None
    failure_n=db.execute("SELECT count(*) FROM retired_delivery WHERE scope=? AND source=? AND json_extract(body,'$.retirement_kind')='expired_pg_failure'",(sb,source)).fetchone()[0] if failure_table else 0
    failure_gc=failure['gc'] if failure else 0
    need(failure_n+failure_gc==(failure['retired'] if failure else 0) and failure_gc<=gc,'retirement.pg_rollup_integrity')
    complete_n,complete_gc=n-failure_n,gc-failure_gc
    need((r is None and complete_n==0 and complete_gc==0) or (r is not None and r['retired']==complete_n+complete_gc),'retirement.rollup_integrity')
    extra={'retired_pg_unknown':failure['retired'] if failure else 0,'retired_pg_unknown_duplicates':failure['duplicates'] if failure else 0,
           'pg_unknown_tombstones':failure_n,'expired_pg_unknown_tombstones':failure_gc} if failure_table else {}
    return {**extra,'configured':True,'output_disposition':policy.output_disposition,'min_completed_age_seconds':policy.min_completed_age_seconds,
        'tombstone_limit':policy.max_tombstones,'tombstones':n,'tombstones_installation':total,'tombstones_remaining':policy.max_tombstones-total,
        'retired_complete':r['retired'] if r else 0,'retired_duplicate_deliveries':r['duplicates'] if r else 0,
        'first_retired_received':r['first_received'] if r else None,'last_retired_received':r['last_received'] if r else None,'tombstone_expiry_supported':bool(horizon)}

_ELIGIBLE = '''SELECT o.* FROM obs o JOIN attempts a ON a.observation=o.id AND a.revision=1
 WHERE o.scope=? AND o.source=? AND o.raw IS NULL AND o.availability='released_complete' AND o.outcome='complete'
 AND o.active_attempt=1 AND o.expires<=? AND a.operation='intake' AND a.outcome='complete' AND a.event IS NOT NULL AND a.completed<=?
 AND NOT EXISTS(SELECT 1 FROM attempts z WHERE z.observation=o.id AND z.revision<>1)
 AND NOT EXISTS(SELECT 1 FROM research_failures f WHERE f.observation=o.id)
 AND NOT EXISTS(SELECT 1 FROM outputs x,json_each(x.refs) t WHERE x.scope=o.scope AND x.source=o.source AND json_extract(t.value,'$[0]')=o.id)
 ORDER BY o.received,o.id LIMIT ?'''

def _check_output_refs(db,sb,source):
    for row in db.execute('SELECT refs,manifest FROM outputs WHERE scope=? AND source=?',(sb,source)):
        refs=load_json(row['refs']);manifest=load_json(row['manifest'])
        need(type(refs) is list and type(manifest) is dict and manifest.get('interpretations')==refs,'retirement.output_ref_integrity')
        for pair in refs:
            need(type(pair) is list and len(pair)==2 and type(pair[1]) is int and pair[1]>=1,'retirement.output_ref_integrity')
            validate_id(pair[0])
            need(db.execute('SELECT 1 FROM obs WHERE id=? AND scope=? AND source=?',(pair[0],sb,source)).fetchone() is not None,'retirement.output_ref_integrity')

def retire(flow,policy,*,limit,apply=False):
    need(isinstance(policy,RetirementPolicy) and type(limit) is int and 0<limit<=flow.policy.max_batch and type(apply) is bool,'retirement.batch')
    with flow._tx():
        return _retire_locked(flow,policy,limit=limit,apply=apply,now=flow._now())

def _retire_locked(flow,policy,*,limit,apply,now):
    sb=canonical_json(policy.scope);source=policy.source;doc=canonical_json(policy.body());installation=policy.scope['installation_id']
    old=flow.db.execute('SELECT body FROM retirement_policy WHERE scope=? AND source=?',(sb,source)).fetchone()
    need(old is None or old[0]==doc,'retirement.policy_conflict')
    cap=flow.db.execute('SELECT max_tombstones FROM retirement_installation_limits WHERE installation=?',(installation,)).fetchone()
    need(cap is None or cap[0]==policy.max_tombstones,'retirement.installation_policy_conflict')
    n=flow.db.execute('SELECT count(*) FROM retired_delivery WHERE installation=?',(installation,)).fetchone()[0]
    need(n<=policy.max_tombstones,'retirement.capacity')
    _check_output_refs(flow.db,sb,source)
    available=policy.max_tombstones-n
    rows=flow.db.execute(_ELIGIBLE,(sb,source,now,now-policy.min_completed_age_seconds,min(limit,available))).fetchall()
    if apply:
        if cap is None:flow.db.execute('INSERT INTO retirement_installation_limits VALUES(?,?)',(installation,policy.max_tombstones))
        if old is None:flow.db.execute('INSERT INTO retirement_policy VALUES(?,?,?)',(sb,source,doc))
        for row in rows:
            oid=row['id'];receipt=flow._describe(oid)
            need(receipt['outcome']=='complete' and receipt['attempt']==1 and receipt['availability']=='released_complete','retirement.receipt_integrity')
            flow.db.execute('INSERT INTO retired_delivery VALUES(?,?,?,?,?,?,?,?,?)',(installation,sb,source,row['upload'],row['position'],row['digest'],oid,canonical_json(receipt),row['duplicates']))
            flow.db.execute('''INSERT INTO retirement_rollup VALUES(?,?,?,?,?,?) ON CONFLICT(scope,source) DO UPDATE SET
                retired=retired+1,duplicates=duplicates+excluded.duplicates,first_received=min(first_received,excluded.first_received),last_received=max(last_received,excluded.last_received)''',
                (sb,source,1,row['duplicates'],row['received'],row['received']))
            need(flow.db.execute('DELETE FROM attempts WHERE observation=? AND revision=1',(oid,)).rowcount==1,'retirement.attempt_changed')
            need(flow.db.execute('DELETE FROM obs WHERE id=?',(oid,)).rowcount==1,'retirement.observation_changed')
    return {'format':FORMAT,'applied':apply,'eligible_this_batch':len(rows),'retired_this_batch':len(rows) if apply else 0,
        'tombstones_before':n,'tombstones_after':n+(len(rows) if apply else 0),'tombstone_limit':policy.max_tombstones,
        'blocked_reason':'retirement.tombstone_capacity' if available==0 else None,'tombstone_expiry_supported':False}
