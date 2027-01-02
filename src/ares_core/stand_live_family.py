"""Owner-local bounded live family observations. Metadata only; no task/model/truth."""
from __future__ import annotations
import argparse,hashlib,hmac,json,os,re
from pathlib import Path
from .contracts import canonical_json,content_digest,load_json,digest_bytes,MAX_INT
from .domains.rules import token,MAX_FIELDS,MAX_INPUT_BYTES
from .runtime_stand import RuntimeStand,_owned_file,StandError
from .runtime_flow import FlowError
from . import runtime_live_origin as origin
from .stand_learning import js,now
from .stand_research import _document,_read_private

FORMAT='ares.local.stand.live-family/1.0.0'
POLICY='ares.local.stand.live-family.policy/1.0.0'
FIELDS={'format','scope','source','operator_id','runtime_stream_id','origin_policy_digest','expires_at_epoch','local_classification_authorized','classifier','max_decisions','max_families','protected_refs_authorized','max_refs_per_family','max_total_refs','sample_max_age_seconds'}
COUNTERS=('scanned','classified','unsupported_schema','ambiguous','unattested','expired','protected_blocked','sample_refs_stored','sample_refs_duplicate','sample_capacity','family_capacity','sample_expired','sample_refs_expired_removed')
TYPES={'string','integer','boolean','null','scalar'}
class LiveFamilyError(ValueError):pass

def need(ok,reason):
    if not ok:raise LiveFamilyError('live_family.'+reason)
def _pairs(pairs):
    d={}
    for k,v in pairs:
        if k in d:raise ValueError('duplicate key')
        d[k]=v
    return d

def _reject(_):raise ValueError('unsupported number')
def _type(v,t):
    return (t=='scalar' and type(v) in (str,int,bool,type(None))) or (t=='string' and type(v) is str) or (t=='integer' and type(v) is int) or (t=='boolean' and type(v) is bool) or (t=='null' and v is None)
def _ascii_literal(v):return type(v) is str and 0<len(v)<=64 and all(32<=ord(c)<=126 for c in v)

def _classifier(c):
    need(type(c) is dict and c.get('kind') in {'strict-json-v1','literal-marker-token-v1'} and c.get('token_kind') in {'decimal','ascii_token'} and type(c.get('max_token_bytes')) is int and 1<=c['max_token_bytes']<=128,'classifier_shape')
    base={'kind','token_kind','max_token_bytes'}
    if c['kind']=='strict-json-v1':
        need(set(c)==base|{'discriminator_key','required_fields','optional_fields'},'classifier_shape');d,r,o=(c[k] for k in ('discriminator_key','required_fields','optional_fields'))
        need(token(d) and type(r) is dict and type(o) is dict and d not in r and d not in o and not set(r)&set(o) and len(r)+len(o)<=MAX_FIELDS and all(token(k) and v in TYPES for k,v in {**r,**o}.items()),'classifier_schema')
    else:
        need(set(c)==base|{'marker','terminator','max_scan_bytes'} and _ascii_literal(c['marker']) and _ascii_literal(c['terminator']) and c['marker']!=c['terminator'] and type(c['max_scan_bytes']) is int and 0<c['max_scan_bytes']<=MAX_INPUT_BYTES,'classifier_marker')
    return c

# Conservative local screening only; not a claim of anonymization or secrecy.
_SECRET=re.compile(r'(?i)(?:["\']?(?:authorization|password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)["\']?\s*[:=]|bearer\s+\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----|[a-z][a-z0-9+.-]*://[^\s/@:]+:[^\s/@]+@|\bsk-[a-z0-9_-]{8,})')
def _protected(text):return bool(_SECRET.search(text))
def _token(c,value):
    if type(value) is not str:return False
    try:raw=value.encode('ascii')
    except UnicodeError:return False
    return 0<len(raw)<=c['max_token_bytes'] and re.fullmatch(r'[0-9]+' if c['token_kind']=='decimal' else r'[A-Za-z0-9_.:-]+',value) is not None

def classify(raw,c):
    """Returns a transient exact lexical token, never expected interpretation."""
    try:
        need(type(raw) is str and 0<len(raw.encode('utf-8','strict'))<=MAX_INPUT_BYTES,'raw')
        if c['kind']=='strict-json-v1':
            doc=json.loads(raw,object_pairs_hook=_pairs,parse_float=_reject,parse_constant=_reject);canonical_json(doc)
            r,o,d=(c[k] for k in ('required_fields','optional_fields','discriminator_key'))
            if type(doc) is not dict or d not in doc or not set(r)<=set(doc) or not set(doc)<=set(r)|set(o)|{d} or not all(_type(doc[k],t) for k,t in {**r,**o}.items() if k in doc):return None,'unsupported_schema'
            value=doc[d]
        else:
            prefix=raw.encode('utf-8')[:c['max_scan_bytes']];marker=c['marker'].encode('ascii');end=c['terminator'].encode('ascii')
            first=prefix.find(marker)
            if first<0:return None,'unsupported_schema'
            if prefix.find(marker,first+1)>=0:return None,'ambiguous'
            start=first+len(marker);stop=prefix.find(end,start)
            if stop<0:return None,'unsupported_schema'
            value=prefix[start:stop].decode('ascii','strict')
        if not _token(c,value):return None,'unsupported_schema'
        # Never use credential-like or long mixed alphanumeric opaque secrets as group token.
        if _protected(value) or (len(value)>=32 and re.fullmatch(r'[A-Za-z0-9]+',value) and re.search(r'[A-Za-z]',value) and re.search(r'[0-9]',value)):return None,'protected_blocked'
        return value,None
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):return None,'unsupported_schema'

def _policy_shape(p,identity,stream):
    need(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==v for k,v in identity.items()) and p['runtime_stream_id']==stream and origin.digest(p['origin_policy_digest']) and p['local_classification_authorized'] is True,'policy_identity')
    _classifier(p['classifier'])
    for k in ('expires_at_epoch','max_decisions','max_families'):need(type(p[k]) is int and 0<p[k]<=MAX_INT,'policy_capacity')
    need(type(p['protected_refs_authorized']) is bool,'sample_authority')
    for k in ('max_refs_per_family','max_total_refs','sample_max_age_seconds'):need(type(p[k]) is int and 0<=p[k]<=MAX_INT,'sample_capacity')
    if p['protected_refs_authorized']:need(0<p['max_refs_per_family']<=p['max_total_refs']<=p['max_families']*p['max_refs_per_family'] and p['sample_max_age_seconds']>0,'sample_capacity')
    else:need(all(p[k]==0 for k in ('max_refs_per_family','max_total_refs','sample_max_age_seconds')),'sample_authority')
    return p

SCHEMA=(
'''CREATE TABLE IF NOT EXISTS stand_live_family_policy(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,key_digest TEXT NOT NULL,cursor INTEGER NOT NULL,revoked INTEGER NOT NULL,counters TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id))''',
'''CREATE TABLE IF NOT EXISTS stand_live_family_group(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,family TEXT NOT NULL,pin_digest TEXT NOT NULL,occurrences INTEGER NOT NULL,PRIMARY KEY(scope,source,operator_id,family))''',
'''CREATE TABLE IF NOT EXISTS stand_live_family_sample(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,family TEXT NOT NULL,input_digest TEXT NOT NULL,observation_id TEXT NOT NULL,attempt INTEGER NOT NULL,expires INTEGER NOT NULL,origin_digest TEXT NOT NULL,feedback_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,family,input_digest))''',)

class LiveFamilyJournal:
    def __init__(self,stand):
        need(type(stand) is RuntimeStand and stand._lock_fd is not None,'stand_required')
        self.stand=stand;self.session=stand.session;self.identity={k:getattr(stand,k) for k in ('scope','source','operator_id')};self.key=(js(stand.scope),stand.source,stand.operator_id);self.stream=stand.flow.research_stream_id
        self.session.require_role('owner');self.session.authorize('family.live.journal')
        with self.session.atomic() as db:
            for stmt in SCHEMA:db.execute(stmt)

    def _key_bytes(self,*,create=False):
        path=self.stand.root/'.live-family-hmac'
        if create and not path.exists() and not path.is_symlink():
            fd=_owned_file(path,create=True)
            with os.fdopen(fd,'wb') as f:f.write(os.urandom(32));f.flush();os.fsync(f.fileno())
            fd=os.open(self.stand.root,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        fd=_owned_file(path,writable=False)
        with os.fdopen(fd,'rb') as f:key=f.read(33)
        need(len(key)==32,'key_integrity');return key

    def _config(self,db):
        row=db.execute('SELECT * FROM stand_live_family_policy WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()
        if row is None:return None
        p=_policy_shape(load_json(row['body']),self.identity,self.stream);counts=load_json(row['counters']);key=self._key_bytes()
        need(content_digest(p)==row['digest'] and hashlib.sha256(key).hexdigest()==row['key_digest'] and origin.digest(row['file_sha']) and row['revoked'] in (0,1) and set(counts)==set(COUNTERS) and all(type(v) is int and 0<=v<=MAX_INT for v in counts.values()),'policy_integrity')
        return p,row['digest'],row['file_sha'],row['cursor'],bool(row['revoked']),counts,key

    def _source_policy(self,p):
        flow=self.stand.flow;sb=canonical_json(self.stand.scope)
        with flow._tx():cfg=origin.policy_for(flow.db,sb,self.stand.source)
        need(cfg is not None and cfg[1]==p['origin_policy_digest'] and cfg[0]['runtime_stream_id']==self.stream and all(cfg[0][k]==v for k,v in self.identity.items()),'origin_policy_mismatch')
        return cfg

    def install(self,body,sha,*,authorize):
        need(authorize is True,'approval_required');self.session.authorize('family.live.approve')
        p=_policy_shape(_document(body,sha),self.identity,self.stream);pd=content_digest(p);src=self._source_policy(p)
        with self.session.atomic() as db:
            old=self._config(db)
            if old:need(old[1]==pd and old[2]==sha,'policy_conflict')
            else:
                need(not src[3] and now()<p['expires_at_epoch']<=src[0]['expires_at_epoch'] and p['sample_max_age_seconds']<=src[0]['max_raw_ttl_seconds'],'policy_inactive')
                k=self._key_bytes(create=True)
                db.execute('INSERT INTO stand_live_family_policy VALUES(?,?,?,?,?,?,?,0,0,?)',(*self.key,js(p),pd,sha,hashlib.sha256(k).hexdigest(),js(dict.fromkeys(COUNTERS,0))))
        return self.status()

    def revoke(self,*,authorize):
        need(authorize is True,'approval_required');self.session.authorize('family.live.revoke')
        with self.session.atomic() as db:
            need(self._config(db) is not None,'policy_missing');db.execute('UPDATE stand_live_family_policy SET revoked=1 WHERE scope=? AND source=? AND operator_id=?',self.key)
        return self.status()

    def _active(self,cfg):
        if cfg is None or cfg[4] or now()>=cfg[0]['expires_at_epoch']:return False
        src=self._source_policy(cfg[0]);return not src[3] and now()<src[0]['expires_at_epoch']

    def _scan(self,limit):
        stand=self.stand
        self.session.authorize('family.live.classify')
        with self.session.atomic() as db:
            cfg=self._config(db)
            if cfg is None:return
            p,pd,_,cursor,_,counts,key=cfg
            # Reference retirement only, not a change to original RAW retention.
            # Explicit ticks still prune bounded expired refs after revocation.
            expired=db.execute('SELECT family,input_digest FROM stand_live_family_sample WHERE scope=? AND source=? AND operator_id=? AND expires<=? ORDER BY expires LIMIT ?',(*self.key,now(),limit)).fetchall()
            for row in expired:db.execute('DELETE FROM stand_live_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=? AND input_digest=?',(*self.key,row['family'],row['input_digest']))
            counts['sample_refs_expired_removed']+=len(expired)
            if not self._active(cfg):
                db.execute('UPDATE stand_live_family_policy SET counters=? WHERE scope=? AND source=? AND operator_id=?',(js(counts),*self.key))
                return
            src=self._source_policy(p)[0]
            high=db.execute('SELECT seq FROM k06_cursors WHERE scope=? AND stream=? AND source=?',(self.key[0],self.stream,stand.source)).fetchone();high=high[0] if high else 0
            need(cursor<=high,'cursor_integrity')
            page=stand.flow.research_failures(stand.scope,stand.source,after=cursor,limit=limit)
            for row in page:
                seq=row['sequence']
                if seq>high or now()>=p['expires_at_epoch'] or counts['scanned']>=p['max_decisions']:break
                cursor=seq;counts['scanned']+=1
                if row['outcome']!='unknown_format' or row['attempt']!=1:counts['unsupported_schema']+=1;continue
                oid=row['observation_id'];att=origin.read(stand.flow,stand.scope,stand.source,oid)
                if att is None:counts['unattested']+=1;continue
                need(att['policy_digest']==p['origin_policy_digest'] and att['classification']==src['classification'] and att['input_digest']==row['input_digest'] and att['pin']==row['pin'],'input_binding')
                try:
                    obs=stand.observation(oid)
                    if obs['availability']!='retained' or obs['attempt']!=1:counts['expired']+=1;continue
                    if obs['outcome']!='unknown_format':counts['unsupported_schema']+=1;continue
                    feedback=stand.feedback(oid,1);fd=content_digest(feedback['feedback_ref'])
                    need(feedback['owner_domain']=='parser' and feedback['outcome']=='unknown_format','feedback_binding')
                    raw=stand.read_failed_input(oid,1,authorize_material=lambda x:content_digest(x['feedback_ref'])==fd)
                except FlowError as e:
                    if str(e) in ('research_input_unavailable','observation_retired','observation_not_found'):counts['expired']+=1;continue
                    raise
                need(digest_bytes(raw.encode('utf-8','strict'))==row['input_digest'],'input_binding')
                if now()>=min(p['expires_at_epoch'],att['raw_expiry_epoch']):counts['expired']+=1;continue
                value,reason=classify(raw,p['classifier'])
                if value is None:counts[reason]+=1;continue
                family=hmac.new(key,canonical_json({'identity':self.identity,'origin_policy_digest':p['origin_policy_digest'],'classification':src['classification'],'classifier_policy_digest':pd,'pin':row['pin'],'discriminator':value}),hashlib.sha256).hexdigest();pin_digest=content_digest(row['pin'])
                g=db.execute('SELECT pin_digest,occurrences FROM stand_live_family_group WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
                if g is None:
                    n=db.execute('SELECT count(*) FROM stand_live_family_group WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()[0]
                    if n>=p['max_families']:counts['family_capacity']+=1;continue
                    db.execute('INSERT INTO stand_live_family_group VALUES(?,?,?,?,?,1)',(*self.key,family,pin_digest))
                else:
                    need(g['pin_digest']==pin_digest,'family_integrity');db.execute('UPDATE stand_live_family_group SET occurrences=occurrences+1 WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family))
                counts['classified']+=1
                if not p['protected_refs_authorized']:continue
                if _protected(raw):counts['protected_blocked']+=1;continue
                expires=min(att['raw_expiry_epoch'],p['expires_at_epoch'],att['received_at_epoch']+p['sample_max_age_seconds'])
                if now()>=expires:counts['sample_expired']+=1;continue
                if db.execute('SELECT 1 FROM stand_live_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=? AND input_digest=?',(*self.key,family,row['input_digest'])).fetchone():counts['sample_refs_duplicate']+=1;continue
                n=db.execute('SELECT count(*) FROM stand_live_family_sample WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()[0]
                m=db.execute('SELECT count(*) FROM stand_live_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()[0]
                if n>=p['max_total_refs'] or m>=p['max_refs_per_family']:counts['sample_capacity']+=1;continue
                db.execute('INSERT INTO stand_live_family_sample VALUES(?,?,?,?,?,?,?,?,?,?)',(*self.key,family,row['input_digest'],oid,1,expires,content_digest(att),fd));counts['sample_refs_stored']+=1
            db.execute('UPDATE stand_live_family_policy SET cursor=?,counters=? WHERE scope=? AND source=? AND operator_id=?',(cursor,js(counts),*self.key))

    def tick(self,*,limit):
        need(type(limit) is int and 1<=limit<=128,'batch')
        with self.session.atomic() as db:cfg=self._config(db)
        if self._active(cfg) and cfg[5]['scanned']<cfg[0]['max_decisions']:self.stand.collect(limit=limit)
        self._scan(limit)
        return self.status()

    def status(self):
        with self.session.atomic() as db:
            cfg=self._config(db)
            if cfg is None:return {'format':FORMAT,**self.identity,'enabled':False,'counts':dict.fromkeys(COUNTERS,0),'family_count':0,'stored_refs':0,'refs_within_deadline_not_availability':0}
            p,pd,_,cursor,revoked,counts,_=cfg
            families=db.execute('SELECT count(*) FROM stand_live_family_group WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()[0]
            refs=db.execute('SELECT count(*),coalesce(sum(expires>?),0) FROM stand_live_family_sample WHERE scope=? AND source=? AND operator_id=?',(now(),*self.key)).fetchone()
            return {'format':FORMAT,**self.identity,'enabled':self._active(cfg),'revoked':revoked,'policy_digest':pd,'expires_at_epoch':p['expires_at_epoch'],'cursor':cursor,'decision_capacity_reached':counts['scanned']>=p['max_decisions'],'counts':counts,'family_count':families,'stored_refs':refs[0],'refs_within_deadline_not_availability':refs[1],'classification':self._source_policy(p)[0]['classification']}

def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('--root',type=Path,required=True);p.add_argument('--runtime',type=Path);sub=p.add_subparsers(dest='command',required=True)
    q=sub.add_parser('approve');q.add_argument('--policy',type=Path,required=True);q.add_argument('--sha256',required=True);q.add_argument('--approve-local-family-observation',action='store_true')
    q=sub.add_parser('revoke');q.add_argument('--approve',action='store_true');q=sub.add_parser('tick');q.add_argument('--limit',type=int,required=True);sub.add_parser('status');a=p.parse_args(argv)
    try:
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
            j=LiveFamilyJournal(stand)
            if a.command=='approve':result=j.install(_read_private(a.policy),a.sha256,authorize=a.approve_local_family_observation)
            elif a.command=='revoke':result=j.revoke(authorize=a.approve)
            elif a.command=='tick':result=j.tick(limit=a.limit)
            else:result=j.status()
        print(js(result));return 0
    except LiveFamilyError as e:print(js({'error':str(e)}));return 1
    except StandError as e:
        print(js({'error':'stand.busy' if str(e)=='stand.busy' else 'live_family.failed_closed'}));return 1
    except Exception:print('{"error":"live_family.failed_closed"}');return 1
if __name__=='__main__':raise SystemExit(main())
