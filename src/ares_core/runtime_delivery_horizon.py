"""Opt-in V2 private Vector delivery horizon; no legacy tombstone expiry.

The first 48 UUID bits encode the immutable epoch milliseconds, leaving 74
random UUID bits. The timestamp is trusted only from the isolated collector.
"""
from dataclasses import dataclass
from .contracts import canonical_json,load_json,validate_id
from .runtime_retention import RetirementPolicy,_retire_locked,need

FORMAT='ares.runtime.delivery-horizon/2'
MAX_MS=(1<<48)-1
MAX_SECONDS=MAX_MS//1000

@dataclass(frozen=True)
class HorizonPolicy:
    retirement: RetirementPolicy
    delivery_horizon_seconds: int
    clock_skew_seconds: int
    def __post_init__(self):
        need(isinstance(self.retirement,RetirementPolicy),'delivery.policy_shape')
        need(type(self.delivery_horizon_seconds) is int and type(self.clock_skew_seconds) is int and
             0<self.clock_skew_seconds<self.delivery_horizon_seconds<=MAX_SECONDS,'delivery.policy_range')
    def body(self):
        return {'format':FORMAT,'retirement':self.retirement.body(),'delivery_horizon_seconds':self.delivery_horizon_seconds,'clock_skew_seconds':self.clock_skew_seconds}
    @classmethod
    def parse(cls,b):
        need(type(b) is dict and set(b)=={'format','retirement','delivery_horizon_seconds','clock_skew_seconds'} and b['format']==FORMAT,'delivery.policy_shape')
        return cls(RetirementPolicy.parse(b['retirement']),b['delivery_horizon_seconds'],b['clock_skew_seconds'])

SCHEMA='''
CREATE TABLE IF NOT EXISTS live_delivery_policy(scope BLOB NOT NULL,source TEXT NOT NULL,body BLOB NOT NULL,
 highwater INTEGER NOT NULL,clock_wall INTEGER NOT NULL,clock_boot TEXT,clock_mono INTEGER,stale_attempts INTEGER NOT NULL DEFAULT 0,gc_count INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(scope,source));
CREATE TABLE IF NOT EXISTS live_delivery_epoch(scope BLOB NOT NULL,source TEXT NOT NULL,upload TEXT NOT NULL,position INTEGER NOT NULL,
 birth_ms INTEGER NOT NULL,PRIMARY KEY(scope,source,upload,position));
CREATE INDEX IF NOT EXISTS live_delivery_cutoff ON live_delivery_epoch(scope,source,birth_ms);
CREATE TRIGGER IF NOT EXISTS live_delivery_no_legacy BEFORE INSERT ON obs
 WHEN EXISTS(SELECT 1 FROM live_delivery_policy WHERE scope=NEW.scope AND source=NEW.source)
 AND NOT EXISTS(SELECT 1 FROM live_delivery_epoch WHERE scope=NEW.scope AND source=NEW.source AND upload=NEW.upload AND position=NEW.position)
 BEGIN SELECT RAISE(ABORT,'delivery.legacy_adapter'); END;
'''

def validate_stamp(upload,birth):
    validate_id(upload)
    need(type(birth) is int and 0<=birth<=MAX_MS and int(upload[:8]+upload[9:13],16)==birth,'delivery.identity_time_mismatch')
    return birth

def _row(db,sb,source):
    return db.execute('SELECT * FROM live_delivery_policy WHERE scope=? AND source=?',(sb,source)).fetchone()

def policy_for(db,sb,source):
    row=_row(db,sb,source)
    return HorizonPolicy.parse(load_json(row['body'])) if row else None

def configure(flow,policy,*,apply=True):
    r=policy.retirement;sb=canonical_json(r.scope);source=r.source;b=canonical_json(policy.body());now,boot,mono=flow._delivery_clock()
    need(0<=now<=MAX_MS,'delivery.clock_range')
    with flow._tx():
        old=_row(flow.db,sb,source)
        need(old is None or old['body']==b,'delivery.policy_conflict')
        # Validate/pin existing retirement policy and its installation cap without
        # discarding any data on activation. Automatic maintenance is later.
        previous=flow.db.execute('SELECT body FROM retirement_policy WHERE scope=? AND source=?',(sb,source)).fetchone()
        need(previous is None or previous[0]==canonical_json(r.body()),'retirement.policy_conflict')
        cap=flow.db.execute('SELECT max_tombstones FROM retirement_installation_limits WHERE installation=?',(r.scope['installation_id'],)).fetchone()
        need(cap is None or cap[0]==r.max_tombstones,'retirement.installation_policy_conflict')
        if not apply:return
        if cap is None:flow.db.execute('INSERT INTO retirement_installation_limits VALUES(?,?)',(r.scope['installation_id'],r.max_tombstones))
        if previous is None:flow.db.execute('INSERT INTO retirement_policy VALUES(?,?,?)',(sb,source,canonical_json(r.body())))
        if old is None:flow.db.execute('INSERT INTO live_delivery_policy(scope,source,body,highwater,clock_wall,clock_boot,clock_mono) VALUES(?,?,?,?,?,?,?)',(sb,source,b,now,now,boot,mono))

def advance(db,row,policy,sample):
    now,boot,mono=sample
    need(type(now) is int and 0<=now<=MAX_MS,'delivery.clock_range')
    skew=policy.clock_skew_seconds*1000
    if now<row['highwater']-skew:return None,'delivery.clock_regression'
    if boot is not None and boot==row['clock_boot'] and mono is not None and row['clock_mono'] is not None:
        elapsed=mono-row['clock_mono']
        if elapsed<0 or abs((now-row['clock_wall'])-elapsed)>skew:
            return None,'delivery.clock_step'
    high=max(now,row['highwater'])
    db.execute('UPDATE live_delivery_policy SET highwater=?,clock_wall=?,clock_boot=?,clock_mono=? WHERE scope=? AND source=?',
               (high,now,boot,mono,row['scope'],row['source']))
    return high,None

def gate(db,sb,source,upload,position,birth,clock,live):
    """Inside the intake transaction. Return (policy, optional closed refusal)."""
    row=_row(db,sb,source)
    if not row:
        need(birth is None,'delivery.not_configured');return None,None
    need(birth is not None and position==0,'delivery.v2_required')
    validate_stamp(upload,birth)
    p=HorizonPolicy.parse(load_json(row['body']));sample=clock()
    high,reason=advance(db,row,p,sample)
    if high is None:return p,{'ack':False,'duplicate':False,'outcome':'backpressure','reason':reason}
    if birth>sample[0]+p.clock_skew_seconds*1000:
        return p,{'ack':False,'duplicate':False,'outcome':'backpressure','reason':'delivery.clock_future'}
    epoch=db.execute('SELECT birth_ms FROM live_delivery_epoch WHERE scope=? AND source=? AND upload=? AND position=?',(sb,source,upload,position)).fetchone()
    tomb=db.execute('SELECT 1 FROM retired_delivery WHERE scope=? AND source=? AND upload=? AND position=?',(sb,source,upload,position)).fetchone()
    if live or tomb:
        need(epoch is not None and epoch[0]==birth,'delivery_identity_conflict')
    else:
        need(epoch is None,'delivery.epoch_integrity')
        if birth<=high-p.delivery_horizon_seconds*1000:
            db.execute('UPDATE live_delivery_policy SET stale_attempts=stale_attempts+1 WHERE scope=? AND source=?',(sb,source))
            return p,{'ack':False,'duplicate':False,'terminal':True,'outcome':'stale_rejected','reason':'delivery.horizon_elapsed'}
    return p,None

def maintain(flow,policy,*,limit):
    """One bounded transaction: advance clock, GC v2 receipts, then retire safe COMPLETE."""
    need(type(limit) is int and 1<=limit<=flow.policy.max_batch,'delivery.batch')
    r=policy.retirement;sb=canonical_json(r.scope);source=r.source
    with flow._tx():
        row=_row(flow.db,sb,source);need(row is not None and row['body']==canonical_json(policy.body()),'delivery.policy_conflict')
        sample=flow._delivery_clock();high,reason=advance(flow.db,row,policy,sample)
        if high is None:return {'blocked_reason':reason}
        cutoff=high-policy.delivery_horizon_seconds*1000
        rows=flow.db.execute('''SELECT t.upload,t.position,t.body FROM retired_delivery t JOIN live_delivery_epoch e
          ON e.scope=t.scope AND e.source=t.source AND e.upload=t.upload AND e.position=t.position
          WHERE t.scope=? AND t.source=? AND e.birth_ms<=? ORDER BY e.birth_ms,t.upload LIMIT ?''',(sb,source,cutoff,limit)).fetchall()
        failure_gc=0
        for item in rows:
            body=load_json(item['body'])
            if body.get('retirement_kind')=='expired_pg_failure':
                need(body['outcome']=='unknown_format','delivery.pg_retirement_integrity')
                failure_gc+=1
            key=sb,source,item['upload'],item['position']
            need(flow.db.execute('DELETE FROM retired_delivery WHERE scope=? AND source=? AND upload=? AND position=?',key).rowcount==1,'delivery.gc_integrity')
            need(flow.db.execute('DELETE FROM live_delivery_epoch WHERE scope=? AND source=? AND upload=? AND position=?',key).rowcount==1,'delivery.gc_integrity')
        if failure_gc:
            need(flow.db.execute('UPDATE pg_failure_retirement_rollup SET gc=gc+? WHERE scope=? AND source=?',(failure_gc,sb,source)).rowcount==1,'delivery.pg_retirement_integrity')
        flow.db.execute('UPDATE live_delivery_policy SET gc_count=gc_count+? WHERE scope=? AND source=?',(len(rows),sb,source))
        result=_retire_locked(flow,r,limit=limit,apply=True,now=sample[0]//1000)
        return {**result,'gc_this_batch':len(rows)}

def status(db,sb,source):
    row=_row(db,sb,source)
    if not row:return None
    p=HorizonPolicy.parse(load_json(row['body']))
    return {'configured':True,'horizon_seconds':p.delivery_horizon_seconds,'clock_skew_seconds':p.clock_skew_seconds,
        'highwater_epoch_ms':row['highwater'],'stale_delivery_attempts':row['stale_attempts'],'expired_v2_tombstones':row['gc_count'],
        'epoch_records':db.execute('SELECT count(*) FROM live_delivery_epoch WHERE scope=? AND source=?',(sb,source)).fetchone()[0]}
