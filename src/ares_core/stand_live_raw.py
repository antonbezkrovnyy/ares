"""Owner-local raw teaching manifests per observation, never grouped by content.

No external call or persisted raw here. Delivery identity belongs to F07.
The manifest is not a provider grant or an independent validation proof.
"""
from .contracts import canonical_json,content_digest,load_json,digest_bytes,MAX_INT
from .domains.rules import MAX_INPUT_BYTES
from .runtime_stand import RuntimeStand
from .runtime_flow import FlowError
from .stand_learning import js,now
from .stand_research import _document
from .live_raw_contract import CATEGORY,check_source
from . import runtime_live_origin as origin

POLICY='ares.local.live-raw.policy/1'
FORMAT='ares.local.live-raw.manifest/1'
FIELDS=set('format scope source operator_id runtime_stream_id origin_policy_digest provider_policy_digest expires_at_epoch max_decisions max_manifests max_sample_bytes raw_teaching_authorized'.split())
SCHEMA=(
'''CREATE TABLE IF NOT EXISTS stand_live_raw_policy(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,revoked INTEGER NOT NULL,cursor INTEGER NOT NULL,decisions INTEGER NOT NULL,PRIMARY KEY(scope,source,operator_id))''',
'''CREATE TABLE IF NOT EXISTS stand_live_raw_manifest(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,observation_id TEXT NOT NULL,attempt INTEGER NOT NULL,digest TEXT NOT NULL,body TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,observation_id,attempt),UNIQUE(scope,source,operator_id,digest))''',
'''CREATE TRIGGER IF NOT EXISTS stand_live_raw_immutable BEFORE UPDATE ON stand_live_raw_manifest BEGIN SELECT RAISE(ABORT,'immutable live raw manifest'); END''',)

class LiveRawError(ValueError): pass

def need(ok,reason):
    if not ok: raise LiveRawError('live_raw.'+reason)

def _shape(p,identity,stream):
    need(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==v for k,v in identity.items()) and p['runtime_stream_id']==stream and origin.digest(p['origin_policy_digest']) and origin.digest(p['provider_policy_digest']) and p['raw_teaching_authorized'] is True,'policy_binding')
    need(all(type(p[k]) is int and 0<p[k]<=MAX_INT for k in ('expires_at_epoch','max_decisions','max_manifests','max_sample_bytes')) and p['max_manifests']<=p['max_decisions'] and p['max_sample_bytes']<=MAX_INPUT_BYTES,'capacity')
    return p

class LiveRawJournal:
    def __init__(self,stand):
        need(type(stand) is RuntimeStand and stand._lock_fd is not None,'stand')
        self.stand=stand;self.session=stand.session
        self.identity={k:getattr(stand,k) for k in ('scope','source','operator_id')}
        self.key=(js(stand.scope),stand.source,stand.operator_id)
        self.stream=stand.flow.research_stream_id
        self.session.require_role('owner');self.session.authorize('family.live.raw.journal')
        with self.session.atomic() as db:
            for sql in SCHEMA:db.execute(sql)
    def _config(self,db):
        r=db.execute('SELECT * FROM stand_live_raw_policy WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()
        if r is None:return None
        p=_shape(load_json(r['body']),self.identity,self.stream)
        need(content_digest(p)==r['digest'] and origin.digest(r['file_sha']) and r['revoked'] in (0,1) and 0<=r['decisions']<=p['max_decisions'] and r['cursor']>=0,'policy_integrity')
        return p,r['digest'],r['file_sha'],bool(r['revoked']),r['cursor'],r['decisions']
    def _source(self,cfg):
        p=cfg[0];s=self.stand
        with s.flow._tx():src=origin.policy_for(s.flow.db,canonical_json(s.scope),s.source)
        need(src is not None and src[1]==p['origin_policy_digest'] and src[0]['runtime_stream_id']==self.stream and all(src[0][k]==v for k,v in self.identity.items()) and p['expires_at_epoch']<=src[0]['expires_at_epoch'],'origin_binding')
        need(not cfg[3] and not src[3] and now()<min(p['expires_at_epoch'],src[0]['expires_at_epoch']),'inactive')
        a=src[0]
        mode=s.reconciler.occurrence_mode(s.source)
        need(mode is not None and mode['identity_mode']=='per_occurrence_v1' and mode['origin_policy_digest']==src[1] and mode['generation_id']==a['generation_id'],'occurrence_mode_required')
        return check_source({**{k:a[k] for k in ('scope','source','operator_id','runtime_stream_id','generation_id','classification','collector_config_sha256','expires_at_epoch','max_raw_ttl_seconds')},'origin_policy_digest':src[1]})
    def install(self,body,sha,*,authorize):
        need(authorize is True,'approval_required');self.session.authorize('family.live.raw.approve')
        p=_shape(_document(body,sha),self.identity,self.stream);pd=content_digest(p);self._source((p,pd,sha,False,0,0))
        with self.session.atomic() as db:
            old=self._config(db)
            if old:need(old[:3]==(p,pd,sha) and not old[3],'policy_conflict')
            else:db.execute('INSERT INTO stand_live_raw_policy VALUES(?,?,?,?,?,?,0,0,0)',(*self.key,js(p),pd,sha))
        return self.status()
    def revoke(self,*,authorize):
        need(authorize is True,'approval_required');self.session.authorize('family.live.raw.revoke')
        with self.session.atomic() as db:
            need(self._config(db) is not None,'policy_missing');db.execute('UPDATE stand_live_raw_policy SET revoked=1 WHERE scope=? AND source=? AND operator_id=?',self.key)
        return self.status()
    def _sample(self,cfg,source,oid,attempt,expected=None):
        s=self.stand;p,pd=cfg[:2]
        if attempt!=1:return None
        att=origin.read(s.flow,s.scope,s.source,oid)
        if att is None:return None
        need(all(att[k]==source[k] for k in ('scope','source','operator_id','runtime_stream_id','generation_id','classification','collector_config_sha256')) and att['policy_digest']==source['origin_policy_digest'],'origin_integrity')
        try:
            ob=s.observation(oid)
            if ob['availability']!='retained' or ob['attempt']!=1 or ob['outcome']!='unknown_format' or ob['pin']!=s.active_pin():return None
            # The pinned learned parser already recognized this intake.
            # It may still need normalization; do not generate another parser task.
            if ob.get('parser_stage',{}).get('state')=='unique_match':return None
            need(origin._pin(ob['pin'])==att['pin'],'pin_integrity')
            expires=min(ob['expires'],att['raw_expiry_epoch'],source['expires_at_epoch'],p['expires_at_epoch'])
            if now()>=expires:return None
            f=s.feedback(oid,1);fd=content_digest(f['feedback_ref'])
            need(f['owner_domain']=='parser' and f['outcome']=='unknown_format','feedback_integrity')
            with self.session.atomic() as db:
                _,exact=s.reconciler._signal(db,f['feedback_ref']['entity']['id'])
                need(exact.get('identity_mode')=='per_occurrence_v1' and exact['observation_id']==oid and exact['attempt']==attempt,'feedback_occurrence')
            raw=s.read_failed_input(oid,1,authorize_material=lambda x:content_digest(x['feedback_ref'])==fd)
        except FlowError as e:
            if str(e) in ('research_input_unavailable','observation_retired','observation_not_found'):return None
            raise
        b=raw.encode('utf-8','strict');need(digest_bytes(b)==att['input_digest'],'input_integrity')
        if not 0<len(b)<=p['max_sample_bytes']:return None
        if expected is not None:need(expected['input_digest']==att['input_digest'] and expected['pin']==att['pin'] and expected['observation_id']==oid,'k06_integrity')
        doc={'format':FORMAT,**self.identity,'runtime_stream_id':self.stream,'classification':CATEGORY,'raw_source':source,'source_policy_digest':pd,'provider_policy_digest':p['provider_policy_digest'],'observation_id':oid,'attempt':1,'origin_digest':content_digest(att),'input_digest':att['input_digest'],'feedback_digest':fd,'pin':ob['pin'],'expires_at_epoch':expires,'input_bytes':len(b),'raw_persisted_here':False}
        return doc,att,raw
    def tick(self,*,limit):
        need(type(limit) is int and 1<=limit<=128,'batch')
        with self.session.atomic() as db:
            cfg=self._config(db);need(cfg is not None,'policy_missing');self._source(cfg)
        self.stand.collect(limit=limit)
        with self.session.atomic() as db:
            cfg=self._config(db);source=self._source(cfg);p=cfg[0];cursor,decisions=cfg[4:];s=self.stand
            n=db.execute("SELECT count(*) FROM stand_live_raw_manifest WHERE scope=? AND source=? AND operator_id=? AND json_extract(body,'$.expires_at_epoch')>?",(*self.key,now())).fetchone()[0]
            high=db.execute('SELECT seq FROM k06_cursors WHERE scope=? AND stream=? AND source=?',(self.key[0],self.stream,s.source)).fetchone();high=high[0] if high else 0
            need(cursor<=high,'cursor_integrity')
            for row in s.flow.research_failures(s.scope,s.source,after=cursor,limit=limit):
                if row['sequence']>high or decisions>=p['max_decisions'] or n>=p['max_manifests'] or now()>=p['expires_at_epoch']:break
                cursor=row['sequence'];decisions+=1
                if row['outcome']!='unknown_format' or row['attempt']!=1:continue
                oid=row['observation_id'];got=self._sample(cfg,source,oid,1,row)
                if got is None:continue
                doc,att,raw=got;d=content_digest(doc)
                old=db.execute('SELECT digest,body FROM stand_live_raw_manifest WHERE scope=? AND source=? AND operator_id=? AND observation_id=? AND attempt=1',(*self.key,oid)).fetchone()
                if old:need(old['digest']==d and load_json(old['body'])==doc,'manifest_conflict');continue
                db.execute('INSERT INTO stand_live_raw_manifest VALUES(?,?,?,?,?,?,?)',(*self.key,oid,1,d,js(doc)));n+=1
            db.execute('UPDATE stand_live_raw_policy SET cursor=?,decisions=? WHERE scope=? AND source=? AND operator_id=?',(cursor,decisions,*self.key))
        return self.status()
    def _read(self,db,digest):
        need(origin.digest(digest),'manifest_digest')
        cfg=self._config(db);need(cfg is not None,'policy_missing');source=self._source(cfg)
        row=db.execute('SELECT * FROM stand_live_raw_manifest WHERE scope=? AND source=? AND operator_id=? AND digest=?',(*self.key,digest)).fetchone();need(row is not None,'manifest_missing')
        doc=load_json(row['body']);need(content_digest(doc)==digest and doc['observation_id']==row['observation_id'] and doc['attempt']==row['attempt'],'manifest_integrity')
        got=self._sample(cfg,source,row['observation_id'],row['attempt']);need(got is not None and got[0]==doc,'material_expired_or_changed')
        _,att,raw=got
        rep={k:doc[k] for k in ('observation_id','attempt','input_digest','feedback_digest')};rep['expires']=doc['expires_at_epoch']
        live_source=check_source({**source,'material_manifest_digest':digest,'material_expires_at_epoch':doc['expires_at_epoch']},material=True)
        return {'manifest':doc,'representative':rep,'origin_receipt':att,'live_source':live_source},raw
    def binding(self,digest):
        with self.session.atomic() as db:return self._read(db,digest)[0]
    def training(self,digest,*,provider_policy_digest,authorize):
        need(authorize is True and origin.digest(provider_policy_digest),'approval_required')
        with self.session.atomic() as db:
            binding,raw=self._read(db,digest);need(binding['manifest']['provider_policy_digest']==provider_policy_digest,'provider_policy_binding');return [raw]
    def scan(self,*,after=0,limit):
        """Opaque ordered metadata; consumer advances cursor only after its durable admission."""
        need(type(after) is int and 0<=after<2**63 and type(limit) is int and 1<=limit<=128,'batch')
        with self.session.atomic() as db:
            cfg=self._config(db);need(cfg is not None,'policy_missing');self._source(cfg)
            rows=db.execute('SELECT rowid,digest,body FROM stand_live_raw_manifest WHERE scope=? AND source=? AND operator_id=? AND rowid>? ORDER BY rowid LIMIT ?',(*self.key,after,limit)).fetchall();out=[]
            for row in rows:
                doc=load_json(row['body']);need(content_digest(doc)==row['digest'],'manifest_integrity')
                out.append({'sequence':row['rowid'],'manifest_digest':row['digest'],'observation_id':doc['observation_id'],'attempt':doc['attempt'],'expires_at_epoch':doc['expires_at_epoch'],'expired':now()>=doc['expires_at_epoch']})
            return out
    def status(self):
        with self.session.atomic() as db:
            cfg=self._config(db);cfg=self._config(db);n=db.execute('SELECT count(*) FROM stand_live_raw_manifest WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()[0];active=False;live_count=db.execute("SELECT count(*) FROM stand_live_raw_manifest WHERE scope=? AND source=? AND operator_id=? AND json_extract(body,'$.expires_at_epoch')>?",(*self.key,now())).fetchone()[0];active=False
            if cfg and not cfg[3] and now()<cfg[0]['expires_at_epoch']:
                try:self._source(cfg);active=True
                except LiveRawError:pass
            return {'configured':cfg is not None,'enabled':active,'policy_digest':cfg[1] if cfg else None,'cursor':cfg[4] if cfg else 0,'decisions':cfg[5] if cfg else 0,'manifests':n,'unexpired_manifests':live_count,'capacity_reached':bool(cfg and (live_count>=cfg[0]['max_manifests'] or cfg[5]>=cfg[0]['max_decisions'])),'external_model_authorized':False}
