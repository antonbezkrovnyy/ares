"""Per-occurrence live Parser queue. Metadata only; no grouping/model/RAW store."""
from uuid import uuid4
from .contracts import canonical_json,content_digest,digest_bytes,load_json,validate_id,MAX_INT
from .runtime_stand import RuntimeStand
from . import runtime_live_origin as origin
from .experiment_admission import CONFIRMED_CHAT_PLAN
from .stand_live_raw import LiveRawJournal,LiveRawError
from .stand_learning import now,js,is_digest
FORMAT='ares.local.live-parser-queue/1'
POLICY='ares.local.live-parser-queue.policy/1'
FIELDS=set('format scope source operator_id runtime_stream_id source_mode_digest origin_policy_digest raw_policy_digest provider_policy_digest max_jobs max_parallel_jobs expires_at_epoch'.split())
JOB_FIELDS=set('format scope source operator_id runtime_stream_id observation_id attempt revision state first_seq expires_at_epoch manifest_digest policy_digest claim_id claim_at_epoch reason'.split())
STATES=('queued','claimed','expired','revoked','blocked','needs_reconcile','staged')
COUNTERS=('expired_skipped','enqueued','capacity_blocked')
SCHEMA=(
'''CREATE TABLE IF NOT EXISTS stand_live_parser_queue(scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,cursor INTEGER NOT NULL,revoked INTEGER NOT NULL,counters TEXT NOT NULL,PRIMARY KEY(scope,stream,source,operator_id))''',
'''CREATE TABLE IF NOT EXISTS stand_live_parser_job(scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,observation TEXT NOT NULL,attempt INTEGER NOT NULL,revision INTEGER NOT NULL,state TEXT NOT NULL,first_seq INTEGER NOT NULL,expires INTEGER NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,stream,source,operator_id,observation,attempt))''',
'''CREATE INDEX IF NOT EXISTS stand_live_parser_job_ready ON stand_live_parser_job(scope,stream,source,operator_id,state,expires,first_seq)''')
class QueueError(ValueError):pass
def need(ok,code):
    if not ok:raise QueueError('live_parser_queue.'+code)
def positive(x):return type(x) is int and 0<x<=MAX_INT
class OccurrenceQueue:
    def __init__(self,stand):
        need(type(stand) is RuntimeStand and stand._lock_fd is not None,'owner_lock')
        self.stand=stand;self.session=stand.session;self.scope=stand.scope;self.source=stand.source;self.stream=stand.flow.research_stream_id
        self.identity={'scope':self.scope,'source':self.source,'operator_id':stand.operator_id,'runtime_stream_id':self.stream};self.key=(self.session.scope_key,self.stream,self.source,stand.operator_id)
        self.session.require_role('owner');self.session.authorize('live.parser.queue.journal');self.raw=LiveRawJournal(stand)
        with self.session.atomic() as db:
            for stmt in SCHEMA:db.execute(stmt)
    def _mode(self):
        m=self.stand.reconciler.occurrence_mode(self.source)
        need(type(m) is dict and m.get('identity_mode')=='per_occurrence_v1' and m.get('scope')==self.scope and m.get('stream_id')==self.stream and m.get('source')==self.source and m.get('operator_id')==self.identity['operator_id'],'occurrence_mode_required');return m
    def _source(self,p):
        m=self._mode();need(content_digest(m)==p['source_mode_digest'] and m['origin_policy_digest']==p['origin_policy_digest'],'source_mode_changed')
        flow=self.stand.flow
        with flow._tx():row=origin.policy_for(flow.db,canonical_json(self.scope),self.source)
        need(row is not None and row[1]==p['origin_policy_digest'] and all(row[0][k]==m[k] for k in ('scope','source','operator_id','generation_id','collector_config_sha256','classification')) and row[0]['runtime_stream_id']==self.stream,'origin_binding')
        with self.session.atomic() as db:rc=self.raw._config(db)
        need(rc is not None and rc[1]==p['raw_policy_digest'] and rc[0]['origin_policy_digest']==p['origin_policy_digest'] and rc[0]['provider_policy_digest']==p['provider_policy_digest'] and p['expires_at_epoch']<=rc[0]['expires_at_epoch'],'raw_policy_binding')
        return row,m,rc
    def _shape(self,p):
        need(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==v for k,v in self.identity.items()) and all(is_digest(p[k]) for k in ('source_mode_digest','origin_policy_digest','raw_policy_digest','provider_policy_digest')) and positive(p['max_jobs']) and positive(p['max_parallel_jobs']) and p['max_parallel_jobs']<=min(p['max_jobs'],CONFIRMED_CHAT_PLAN.max_concurrent) and positive(p['expires_at_epoch']),'policy')
        return p
    def _policy(self,db):
        r=db.execute('SELECT * FROM stand_live_parser_queue WHERE scope=? AND stream=? AND source=? AND operator_id=?',self.key).fetchone()
        if r is None:return None
        p=self._shape(load_json(r['body']));c=load_json(r['counters']);need(content_digest(p)==r['digest'] and is_digest(r['file_sha']) and type(r['cursor']) is int and r['cursor']>=0 and r['revoked'] in (0,1) and set(c)==set(COUNTERS) and all(type(v) is int and 0<=v<=MAX_INT for v in c.values()),'integrity')
        return p,r['digest'],r['file_sha'],r['cursor'],bool(r['revoked']),c
    def _active(self,cfg):
        if cfg is None or cfg[4] or now()>=cfg[0]['expires_at_epoch']:return False
        src,_,rc=self._source(cfg[0]);return not src[3] and not rc[3] and now()<min(src[0]['expires_at_epoch'],rc[0]['expires_at_epoch'])
    def install(self,body,sha,*,authorize):
        need(authorize is True and type(body) is bytes and is_digest(sha) and digest_bytes(body)==sha,'approval_required');self.session.authorize('live.parser.queue.approve')
        p=self._shape(load_json(body));src,_,rc=self._source(p);d=content_digest(p)
        with self.session.atomic() as db:
            old=self._policy(db)
            if old:need(old[1]==d and old[2]==sha,'policy_conflict')
            else:
                need(not src[3] and not rc[3] and now()<p['expires_at_epoch']<=min(src[0]['expires_at_epoch'],rc[0]['expires_at_epoch']),'policy_inactive')
                db.execute('INSERT INTO stand_live_parser_queue VALUES(?,?,?,?,?,?,?,0,0,?)',(*self.key,js(p),d,sha,js(dict.fromkeys(COUNTERS,0))))
        return self.status()
    def _job(self,db,oid,attempt):
        validate_id(oid);need(positive(attempt),'attempt')
        r=db.execute('SELECT * FROM stand_live_parser_job WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=?',(*self.key,oid,attempt)).fetchone()
        if r is None:return None
        v=load_json(r['body']);need(type(v) is dict and set(v)==JOB_FIELDS and v['format']==FORMAT and content_digest(v)==r['digest'] and all(v[k]==x for k,x in self.identity.items()) and (v['observation_id'],v['attempt'],v['revision'],v['state'],v['first_seq'],v['expires_at_epoch'])==(oid,attempt,r['revision'],r['state'],r['first_seq'],r['expires']) and v['state'] in STATES and attempt==1 and all(positive(v[k]) for k in ('revision','first_seq','expires_at_epoch')) and all(is_digest(v[k]) for k in ('manifest_digest','policy_digest')),'job_integrity')
        claimed=v['claim_id'] is not None
        if claimed:validate_id(v['claim_id']);need(positive(v['claim_at_epoch']) and v['claim_at_epoch']<v['expires_at_epoch'],'job_integrity')
        else:need(v['claim_at_epoch'] is None,'job_integrity')
        valid=(v['state'] in ('queued','expired') and not claimed and v['reason']==(None if v['state']=='queued' else 'manifest_expired')) or (v['state']=='claimed' and claimed and v['reason'] is None) or (v['state']=='blocked' and ((claimed and v['reason']=='claim_blocked') or (not claimed and v['reason']=='manifest_stale'))) or (v['state']=='needs_reconcile' and claimed and v['reason']=='claim_requires_review') or (v['state']=='staged' and claimed and v['reason']=='lexical_candidate_only')
        need(valid,'job_integrity');return v
    def _save(self,db,v,**changes):
        n={**v,**changes,'revision':v['revision']+1};need(n['state'] in STATES,'state')
        changed=db.execute('UPDATE stand_live_parser_job SET revision=?,state=?,expires=?,body=?,digest=? WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=? AND revision=? AND digest=?',(n['revision'],n['state'],n['expires_at_epoch'],js(n),content_digest(n),*self.key,v['observation_id'],v['attempt'],v['revision'],content_digest(v))).rowcount
        need(changed==1,'job_conflict');return n
    def scan(self,*,limit):
        need(type(limit) is int and 1<=limit<=128,'batch');self.session.authorize('live.parser.queue.scan')
        with self.session.atomic() as db:
            cfg=self._policy(db);need(cfg is not None,'policy_missing')
            if not self._active(cfg):return self.status()
            p,d,_,cursor,_,counts=cfg
            n=db.execute("SELECT count(*) FROM stand_live_parser_job WHERE scope=? AND stream=? AND source=? AND operator_id=? AND state IN ('queued','claimed','needs_reconcile')",self.key).fetchone()[0]
            for row in self.raw.scan(after=cursor,limit=limit):
                seq=row['sequence'];oid=row['observation_id'];attempt=row['attempt'];need(type(seq) is int and seq>cursor and attempt==1 and is_digest(row['manifest_digest']) and positive(row['expires_at_epoch']),'manifest_binding');validate_id(oid)
                old=self._job(db,oid,attempt)
                if old:
                    need(old['manifest_digest']==row['manifest_digest'] and old['first_seq']==seq,'manifest_conflict');cursor=seq;continue
                if row['expired'] or now()>=min(row['expires_at_epoch'],p['expires_at_epoch']):counts['expired_skipped']+=1;cursor=seq;continue
                if n>=p['max_jobs']:counts['capacity_blocked']+=1;break # leave cursor before unadmitted job
                v={'format':FORMAT,**self.identity,'observation_id':oid,'attempt':attempt,'revision':1,'state':'queued','first_seq':seq,'expires_at_epoch':min(row['expires_at_epoch'],p['expires_at_epoch']),'manifest_digest':row['manifest_digest'],'policy_digest':d,'claim_id':None,'claim_at_epoch':None,'reason':None}
                db.execute('INSERT INTO stand_live_parser_job VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(*self.key,oid,attempt,1,'queued',seq,v['expires_at_epoch'],js(v),content_digest(v)));counts['enqueued']+=1;n+=1;cursor=seq
            db.execute('UPDATE stand_live_parser_queue SET cursor=?,counters=? WHERE scope=? AND stream=? AND source=? AND operator_id=?',(cursor,js(counts),*self.key))
        return self.status()
    def claim(self,*,authorize):
        need(authorize is True,'claim_approval');self.session.authorize('live.parser.queue.claim')
        with self.session.atomic() as db:
            cfg=self._policy(db);need(cfg is not None and self._active(cfg),'policy_inactive');p,d=cfg[:2]
            used=db.execute("SELECT count(*) FROM stand_live_parser_job WHERE scope=? AND stream=? AND source=? AND operator_id=? AND state IN ('claimed','needs_reconcile')",self.key).fetchone()[0]
            if used>=p['max_parallel_jobs']:return None
            r=db.execute("SELECT observation,attempt FROM stand_live_parser_job WHERE scope=? AND stream=? AND source=? AND operator_id=? AND state='queued' ORDER BY expires,first_seq LIMIT 1",self.key).fetchone()
            if r is None:return None
            v=self._job(db,r['observation'],r['attempt']);need(v['policy_digest']==d,'policy_binding')
            if now()>=v['expires_at_epoch']:
                self._save(db,v,state='expired',reason='manifest_expired');return None
            try:b=self.raw.binding(v['manifest_digest'])
            except LiveRawError as e:
                if str(e)=='live_raw.material_expired_or_changed':self._save(db,v,state='blocked',reason='manifest_stale');return None
                raise
            doc=b['manifest'];src=b['live_source'];need(content_digest(doc)==v['manifest_digest'] and doc['observation_id']==v['observation_id'] and doc['attempt']==v['attempt'] and doc['provider_policy_digest']==p['provider_policy_digest'] and doc['source_policy_digest']==p['raw_policy_digest'] and src['origin_policy_digest']==p['origin_policy_digest'] and src['material_manifest_digest']==v['manifest_digest'] and src['material_expires_at_epoch']>=v['expires_at_epoch'],'material_binding')
            f=self.stand.feedback(v['observation_id'],v['attempt']);need(f['owner_domain']=='parser' and f['outcome']=='unknown_format' and content_digest(f['feedback_ref'])==doc['feedback_digest'],'feedback_binding')
            fid=f['feedback_ref']['entity']['id'];n=db.execute('SELECT count(*) FROM k06_occurrences WHERE scope=? AND stream=? AND feedback=?',(self.key[0],self.stream,fid)).fetchone()[0];need(n==1,'occurrence_mode_required')
            need(now()<v['expires_at_epoch'],'manifest_expired')
            return self._save(db,v,state='claimed',claim_id=str(uuid4()),claim_at_epoch=now())
    def close_claim(self,oid,attempt,claim_id,revision,*,state,authorize):
        # Claim-only slice: no F03 success or provider settlement can be invented.
        need(authorize is True and state in ('blocked','needs_reconcile'),'claim_approval');validate_id(claim_id);self.session.authorize('live.parser.queue.close_claim')
        with self.session.atomic() as db:
            v=self._job(db,oid,attempt);need(v is not None and v['state']=='claimed' and v['revision']==revision and v['claim_id']==claim_id,'claim_conflict')
            return self._save(db,v,state=state,reason='claim_requires_review' if state=='needs_reconcile' else 'claim_blocked')
    def revoke(self,*,authorize):
        need(authorize is True,'approval_required');self.session.authorize('live.parser.queue.revoke')
        with self.session.atomic() as db:
            need(self._policy(db) is not None,'policy_missing');db.execute('UPDATE stand_live_parser_queue SET revoked=1 WHERE scope=? AND stream=? AND source=? AND operator_id=?',self.key)
        return self.status()
    def status(self):
        with self.session.atomic() as db:
            cfg=self._policy(db);counts=dict.fromkeys(STATES,0);rows=db.execute('SELECT state,count(*) FROM stand_live_parser_job WHERE scope=? AND stream=? AND source=? AND operator_id=? GROUP BY state',self.key).fetchall()
            for k,n in rows:need(k in STATES,'job_integrity');counts[k]=n
            return {'format':FORMAT,'enabled':self._active(cfg),'cursor':cfg[3] if cfg else 0,'policy_digest':cfg[1] if cfg else None,'counts':counts,'counters':cfg[5] if cfg else dict.fromkeys(COUNTERS,0),'capacity_reached':bool(cfg and sum(counts[k] for k in ('queued','claimed','needs_reconcile'))>=cfg[0]['max_jobs']),'claim_only':True,'provider_calls_added_by_command':0,'actual_provider_slots_unobserved':True}
