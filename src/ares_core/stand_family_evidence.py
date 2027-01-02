"""Bounded synthetic protocol-family evidence. No model/task/publication/activation."""
from __future__ import annotations
import argparse,json,hashlib
from pathlib import Path
from .contracts import canonical_json,content_digest,load_json,digest_bytes,MAX_INT
from .domains.rules import token,capture_path,MAX_FIELDS,MAX_INPUT_BYTES
from .parser_controls import MAX_CONTROLS,freeze_controls
from .runtime_stand import RuntimeStand
from .stand_learning import need,js,now,is_digest,LearningError
from .stand_research import _document,_read_private
from .fixture_ingress import read_fixture_manifest,FixtureError

FORMAT='ares.local.stand.family-evidence/1.0.0'
POLICY='ares.local.stand.family-evidence.policy/1.0.0'
MANIFEST='ares.local.stand.family-evidence.manifest/1.0.0'
LANES=('training','validation','blind')
QUOTAS=('training','validation_positive','validation_boundary','validation_negative','blind_positive','blind_boundary','blind_negative')
TYPES=('string','integer','boolean','null','scalar')
FIELDS=set('format scope source operator_id classification expires_at_epoch discriminator_key required_fields optional_fields partition_seed partition_weights quotas max_families max_samples_per_family'.split())

def _pairs(pairs):
    value={}
    for key,v in pairs:
        if key in value:raise ValueError('duplicate key')
        value[key]=v
    return value

def _reject_number(_):raise ValueError('unsupported number')

def _type(v,t):
    return (t=='scalar' and type(v) in (str,int,bool,type(None))) or (t=='string' and type(v) is str) or (t=='integer' and type(v) is int) or (t=='boolean' and type(v) is bool) or (t=='null' and v is None)

def _decode(raw,p):
    """Independent standard JSON oracle, never calls F05 candidate/model."""
    try:
        need(type(raw) is str and 0<len(raw.encode('utf-8','strict'))<=MAX_INPUT_BYTES,'family_raw')
        obj=json.loads(raw,object_pairs_hook=_pairs,parse_float=_reject_number,parse_constant=_reject_number)
        canonical_json(obj) # bounded exact ints/Unicode, no unsupported scalar
        keys=p['required_fields'];optional=p['optional_fields'];dis=p['discriminator_key']
        need(type(obj) is dict and type(obj.get(dis)) is str and 0<len(obj[dis])<=128 and set(keys)<=set(obj) and set(obj)<=set(keys)|set(optional)|{dis},'family_schema')
        need(all(_type(obj[k],t) for k,t in {**keys,**optional}.items() if k in obj),'family_schema')
        captures={}
        for k in sorted(set(keys)|set(optional)):
            captures[k]={'state':'present' if k in obj else 'missing','path':capture_path('json-object',k)}
            if k in obj:captures[k]['value']=obj[k]
        expected={'outcome':'unique_match','captures':captures,'residual':''}
        # Optional absence is independently defined boundary by protocol policy.
        category='boundary' if any(k not in obj for k in optional) else 'positive'
        return obj[dis],category,expected
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):return None

def _lane(p,digest):
    weights=p['partition_weights'];n=int(hashlib.sha256(bytes.fromhex(p['partition_seed'])+bytes.fromhex(digest)).hexdigest(),16)%sum(weights.values())
    for lane in LANES:
        if n<weights[lane]:return lane
        n-=weights[lane]
    raise LearningError('learning.family_partition')

def _policy_shape(p,identity):
    need(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==v for k,v in identity.items()) and p['classification']=='synthetic_fixture','family_policy_binding')
    dis=p['discriminator_key'];r=p['required_fields'];o=p['optional_fields']
    need(token(dis) and type(r) is dict and type(o) is dict and bool(r) and bool(o) and dis not in r and dis not in o and not set(r)&set(o) and len(r)+len(o)<=MAX_FIELDS,'family_schema')
    need(all(token(k) and v in TYPES for k,v in {**r,**o}.items()),'family_schema')
    need(is_digest(p['partition_seed']) and type(p['partition_weights']) is dict and set(p['partition_weights'])==set(LANES) and all(type(v) is int and 0<v<=MAX_INT for v in p['partition_weights'].values()),'family_partition')
    q=p['quotas'];need(type(q) is dict and set(q)==set(QUOTAS) and all(type(v) is int and v>0 for v in q.values()),'family_quotas')
    need(q['training']<=16 and 0<sum(q[k] for k in q if k.startswith('validation'))<=MAX_CONTROLS and 0<sum(q[k] for k in q if k.startswith('blind'))<=MAX_CONTROLS,'family_quotas')
    need(all(type(p[k]) is int and 0<p[k]<=MAX_INT for k in ('expires_at_epoch','max_families','max_samples_per_family')) and p['max_families']>=2 and p['max_samples_per_family']>=sum(q[k] for k in q if not k.endswith('negative')),'family_capacity')
    return p

SCHEMA=(
'''CREATE TABLE IF NOT EXISTS stand_family_policy(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,stream TEXT NOT NULL,cursor INTEGER NOT NULL,revoked INTEGER NOT NULL,counters TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id))''',
'''CREATE TABLE IF NOT EXISTS stand_family_generation(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,family TEXT NOT NULL,pin TEXT NOT NULL,state TEXT NOT NULL,manifest TEXT,manifest_digest TEXT,PRIMARY KEY(scope,source,operator_id,family))''',
'''CREATE TABLE IF NOT EXISTS stand_family_sample(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,family TEXT NOT NULL,input_digest TEXT NOT NULL,sequence INTEGER NOT NULL,observation_id TEXT NOT NULL,attempt INTEGER NOT NULL,expires INTEGER NOT NULL,lane TEXT NOT NULL,category TEXT NOT NULL,feedback_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,family,input_digest))''',
'''CREATE INDEX IF NOT EXISTS stand_family_sample_lane ON stand_family_sample(scope,source,operator_id,family,lane,category,sequence)''')
COUNTERS=('classified','duplicate_content','unsupported','expired','unapproved_origin','after_freeze','capacity_blocked')

class FamilyEvidenceJournal:
    def __init__(self,stand):
        need(type(stand) is RuntimeStand and stand._lock_fd is not None,'family_stand_required')
        self.stand=stand;self.session=stand.session
        self.identity={'scope':stand.scope,'source':stand.source,'operator_id':stand.operator_id}
        self.key=(js(stand.scope),stand.source,stand.operator_id);self.stream=stand.flow.research_stream_id
        self.session.require_role('owner');self.session.authorize('family.evidence.journal')
        with self.session.atomic() as db:
            for stmt in SCHEMA:db.execute(stmt)
    def _config(self,db):
        row=db.execute('SELECT * FROM stand_family_policy WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()
        if row is None:return None
        p=_policy_shape(load_json(row['body']),self.identity);counts=load_json(row['counters'])
        need(content_digest(p)==row['digest'] and row['stream']==self.stream and row['revoked'] in (0,1) and set(counts)==set(COUNTERS) and all(type(v) is int and v>=0 for v in counts.values()),'family_policy_integrity')
        return p,row['digest'],row['file_sha'],row['cursor'],bool(row['revoked']),counts
    def install(self,body,sha,*,authorize):
        need(authorize is True,'family_approval_required');self.session.authorize('family.evidence.approve')
        p=_policy_shape(_document(body,sha),self.identity);digest=content_digest(p)
        with self.session.atomic() as db:
            old=self._config(db)
            if old:need(old[1]==digest and old[2]==sha,'family_policy_conflict')
            else:
                need(now()<p['expires_at_epoch'],'family_policy_expired')
                db.execute('INSERT INTO stand_family_policy VALUES(?,?,?,?,?,?,?,0,0,?)',(*self.key,js(p),digest,sha,self.stream,js(dict.fromkeys(COUNTERS,0))))
        return self.status()
    def revoke(self,*,authorize):
        need(authorize is True,'family_approval_required');self.session.authorize('family.evidence.revoke')
        with self.session.atomic() as db:
            need(self._config(db) is not None,'family_policy_missing')
            db.execute('UPDATE stand_family_policy SET revoked=1 WHERE scope=? AND source=? AND operator_id=?',self.key)
        return self.status()
    def _family(self,p,digest,pin,value):
        return content_digest({'identity':self.identity,'policy_digest':digest,'pin':pin,'discriminator':value})
    def _sample_raw(self,oid,attempt,input_digest,feedback_digest,pin):
        """Only exact retained input with approved synthetic origin; no raw saved here."""
        from .runtime_flow import FlowError
        stand=self.stand;obs=stand.observation(oid)
        if obs['availability']!='retained' or obs['attempt']!=attempt:return None,'expired'
        if obs['outcome']!='unknown_format' or obs['pin']!=pin or stand.active_pin()!=pin:return None,'unsupported'
        f=stand.feedback(oid,attempt)
        need(content_digest(f['feedback_ref'])==feedback_digest and f['owner_domain']=='parser' and f['outcome']=='unknown_format','family_feedback_changed')
        origin=stand.flow.ingress_origin(stand.scope,oid)
        need(origin['input_digest']==input_digest and origin['source']==stand.source and origin['runtime_stream_id']==self.stream,'family_input_binding')
        try:m=read_fixture_manifest(stand.root/'fixture-uploads.db',scope=stand.scope,source=stand.source,upload_id=origin['upload_id'],operator_id=stand.operator_id,runtime_stream_id=self.stream)
        except (FixtureError,FileNotFoundError):return None,'unapproved_origin'
        if m['classification']!='synthetic_fixture' or not 0<=origin['position']<m['row_count']:return None,'unapproved_origin'
        try:
            raw=stand.read_failed_input(oid,attempt,authorize_material=lambda x:content_digest(x['feedback_ref'])==feedback_digest)
        except FlowError as e:
            if str(e)=='research_input_unavailable':return None,'expired'
            raise
        need(digest_bytes(raw.encode('utf-8','strict'))==input_digest,'family_input_binding')
        return (raw,obs['expires']),None
    def _scan(self,limit):
        stand=self.stand
        with self.session.atomic() as db:
            cfg=self._config(db)
            if cfg is None or cfg[4] or now()>=cfg[0]['expires_at_epoch']:return
            p,digest,_,cursor,_,counts=cfg
            high=db.execute('SELECT seq FROM k06_cursors WHERE scope=? AND stream=? AND source=?',(self.key[0],self.stream,stand.source)).fetchone()
            high=high[0] if high else 0
            need(cursor<=high,'family_cursor')
            page=stand.flow.research_failures(stand.scope,stand.source,after=cursor,limit=limit)
            for row in page:
                seq=row['sequence']
                if seq>high or now()>=p['expires_at_epoch']:break
                active=stand.active_pin()
                if row['outcome']!='unknown_format' or row['attempt']!=1 or active is None or row['pin']!={k:active[k] for k in ('scope','source_id','bundle_id','artifact_digest')}:
                    counts['unsupported']+=1;cursor=seq;continue
                f=stand.feedback(row['observation_id'],row['attempt']);fd=content_digest(f['feedback_ref'])
                got,reason=self._sample_raw(row['observation_id'],row['attempt'],row['input_digest'],fd,active)
                if got is None:counts[reason]+=1;cursor=seq;continue
                raw,expires=got;decoded=_decode(raw,p)
                if decoded is None:counts['unsupported']+=1;cursor=seq;continue
                value,category,_=decoded;family=self._family(p,digest,active,value)
                g=db.execute('SELECT pin,state FROM stand_family_generation WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
                if g is None:
                    total=db.execute('SELECT count(*) FROM stand_family_generation WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()[0]
                    if total>=p['max_families']:counts['capacity_blocked']+=1;break
                    db.execute("INSERT INTO stand_family_generation VALUES(?,?,?,?,?,'collecting',NULL,NULL)",(*self.key,family,js(active)))
                else:need(load_json(g['pin'])==active,'family_pin_integrity')
                dup=db.execute('SELECT 1 FROM stand_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=? AND input_digest=?',(*self.key,family,row['input_digest'])).fetchone()
                if dup:
                    counts['duplicate_content']+=1;cursor=seq;continue
                if g is not None and g['state']!='collecting':counts['after_freeze']+=1;cursor=seq;continue
                total=db.execute('SELECT count(*) FROM stand_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()[0]
                if total>=p['max_samples_per_family']:counts['capacity_blocked']+=1;break
                lane=_lane(p,row['input_digest'])
                db.execute('INSERT INTO stand_family_sample VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(*self.key,family,row['input_digest'],seq,row['observation_id'],row['attempt'],expires,lane,category,fd))
                counts['classified']+=1;cursor=seq
            db.execute('UPDATE stand_family_policy SET cursor=?,counters=? WHERE scope=? AND source=? AND operator_id=?',(cursor,js(counts),*self.key))
    def tick(self,*,limit):
        need(type(limit) is int and 1<=limit<=128,'family_batch')
        with self.session.atomic() as db:cfg=self._config(db)
        if cfg and not cfg[4] and now()<cfg[0]['expires_at_epoch']:
            self.stand.collect(limit=limit);self._scan(limit)
        return self.status()
    def _select(self,db,p,family,pin):
        rows=[];cut=self.stand.flow._now()
        for role in QUOTAS:
            if role=='training':lane,category,negative='training',None,False
            else:
                lane,category=role.split('_',1);negative=category=='negative'
                if negative:category=None
            where='s.scope=? AND s.source=? AND s.operator_id=? AND s.lane=? AND s.expires>? AND g.pin=?'
            args=[*self.key,lane,cut,js(pin)]
            where+=' AND s.family<>?' if negative else ' AND s.family=?';args.append(family)
            if category is not None:where+=' AND s.category=?';args.append(category)
            selected=db.execute('''SELECT s.* FROM stand_family_sample s JOIN stand_family_generation g ON g.scope=s.scope AND g.source=s.source AND g.operator_id=s.operator_id AND g.family=s.family WHERE '''+where+' ORDER BY s.sequence,s.input_digest LIMIT ?',(*args,p['quotas'][role])).fetchall()
            if len(selected)!=p['quotas'][role]:return None,role
            rows.extend((role,r) for r in selected)
        need(len({r['input_digest'] for _,r in rows})==len(rows),'family_partition_overlap')
        return rows,None
    def _expected(self,p,digest,target,pin,role,r):
        need(now()<p['expires_at_epoch'],'family_policy_inactive')
        need(role in QUOTAS and r['lane']==role.split('_',1)[0],'family_lane_binding')
        got,reason=self._sample_raw(r['observation_id'],r['attempt'],r['input_digest'],r['feedback_digest'],pin)
        need(got is not None,'family_evidence_unavailable')
        raw,expires=got;decoded=_decode(raw,p)
        need(decoded is not None and expires==r['expires'],'family_evidence_changed')
        value,category,expected=decoded;actual=self._family(p,digest,pin,value)
        need(actual==r['family'] and category==r['category'] and _lane(p,r['input_digest'])==r['lane'],'family_evidence_changed')
        if role.endswith('_negative'):
            need(actual!=target,'family_negative_binding')
            expected={'outcome':'candidate_rejected','captures':None,'residual':raw};category='negative'
        else:need(actual==target,'family_positive_binding')
        if role not in ('training',):need(role.endswith('_'+category),'family_category_binding')
        return raw,category,expected
    @staticmethod
    def _ref(r):
        return {k:r[k] for k in ('family','input_digest','sequence','observation_id','attempt','expires','lane','category','feedback_digest')}
    def _manifest(self,g,p,digest,family,pin):
        m=load_json(g['manifest'])
        need(type(m) is dict and set(m)==set('format scope source operator_id stream policy_digest family pin freeze_cursor rows'.split())
             and m['format']==MANIFEST and content_digest(m)==g['manifest_digest'] and m['policy_digest']==digest and m['family']==family and m['stream']==self.stream and m['pin']==pin and all(m[k]==v for k,v in self.identity.items())
             and type(m['freeze_cursor']) is int and m['freeze_cursor']>=0 and type(m['rows']) is list and len(m['rows'])==sum(p['quotas'].values()),'family_manifest_integrity')
        roles=[r for r in QUOTAS for _ in range(p['quotas'][r])]
        seen=set()
        for role,entry in zip(roles,m['rows']):
            need(type(entry) is dict and set(entry)=={'role','sample','expected_digest','control_category'} and entry['role']==role and is_digest(entry['expected_digest']),'family_manifest_integrity')
            sample=entry['sample']
            need(type(sample) is dict and set(sample)==set('family input_digest sequence observation_id attempt expires lane category feedback_digest'.split())
                 and is_digest(sample['input_digest']) and sample['input_digest'] not in seen and is_digest(sample['feedback_digest']) and is_digest(sample['family'])
                 and sample['lane']==role.split('_',1)[0] and type(sample['sequence']) is int and 0<sample['sequence']<=m['freeze_cursor'],'family_manifest_integrity')
            seen.add(sample['input_digest'])
        return m
    def freeze(self,family,*,authorize):
        need(authorize is True and is_digest(family),'family_freeze_approval');self.session.authorize('family.evidence.freeze')
        with self.session.atomic() as db:
            cfg=self._config(db);need(cfg is not None and not cfg[4] and now()<cfg[0]['expires_at_epoch'],'family_policy_inactive')
            p,digest,_,cursor,_,_=cfg
            g=db.execute('SELECT * FROM stand_family_generation WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
            need(g is not None,'family_not_found');pin=load_json(g['pin'])
            if g['state']=='frozen':
                manifest=self._manifest(g,p,digest,family,pin)
                return {'format':FORMAT,'family':family,'state':'frozen','manifest_digest':g['manifest_digest'],'rows':len(manifest['rows'])}
            need(g['state']=='collecting' and pin==self.stand.active_pin(),'family_pin_changed')
            chosen,missing=self._select(db,p,family,pin)
            if chosen is None:return {'format':FORMAT,'family':family,'state':'collecting','missing_role':missing}
            selected=[]
            for role,r in chosen:
                raw,cat,expected=self._expected(p,digest,family,pin,role,r)
                selected.append({'role':role,'sample':self._ref(r),'expected_digest':content_digest(expected),'control_category':cat})
            manifest={'format':MANIFEST,**self.identity,'stream':self.stream,'policy_digest':digest,'family':family,'pin':pin,'freeze_cursor':cursor,'rows':selected}
            need(now()<p['expires_at_epoch'],'family_policy_inactive')
            md=content_digest(manifest)
            n=db.execute("UPDATE stand_family_generation SET state='frozen',manifest=?,manifest_digest=? WHERE scope=? AND source=? AND operator_id=? AND family=? AND state='collecting'",(js(manifest),md,*self.key,family)).rowcount
            need(n==1,'family_manifest_conflict')
            return {'format':FORMAT,'family':family,'state':'frozen','manifest_digest':md,'rows':len(selected)}
    def materialize(self,family,manifest_digest,*,authorize):
        """Private local binder only; never CLI output. Recheck exact retained bytes."""
        need(authorize is True and is_digest(family) and is_digest(manifest_digest),'family_material_approval');self.session.authorize('family.evidence.material')
        with self.session.atomic() as db:
            cfg=self._config(db);need(cfg is not None and not cfg[4] and now()<cfg[0]['expires_at_epoch'],'family_policy_inactive')
            p,digest=cfg[:2]
            g=db.execute('SELECT * FROM stand_family_generation WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
            need(g is not None and g['state']=='frozen' and g['manifest_digest']==manifest_digest,'family_manifest_binding')
            pin=load_json(g['pin']);m=self._manifest(g,p,digest,family,pin)
            need(pin==self.stand.active_pin() and m['freeze_cursor']<=cfg[3],'family_manifest_integrity')
            result={'manifest_digest':manifest_digest,'training':[],'controls':[],'blind_controls':[]}
            for i,entry in enumerate(m['rows']):
                role=entry['role'];sample=entry['sample']
                r=db.execute('SELECT * FROM stand_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=? AND input_digest=?',(*self.key,sample['family'],sample['input_digest'])).fetchone()
                need(r is not None and self._ref(r)==sample and sample['sequence']<=m['freeze_cursor'],'family_sample_binding')
                raw,cat,expected=self._expected(p,digest,family,pin,role,r)
                need(content_digest(expected)==entry['expected_digest'] and cat==entry['control_category'],'family_expected_changed')
                if role=='training':result['training'].append(raw)
                else:result['controls' if role.startswith('validation') else 'blind_controls'].append({'id':'sample.'+str(i),'category':cat,'raw':raw,'expected':expected})
            freeze_controls(result['controls']);freeze_controls(result['blind_controls'])
            need(now()<p['expires_at_epoch'],'family_policy_inactive')
            return result
    def status(self,*,limit=32):
        need(type(limit) is int and 1<=limit<=128,'family_batch')
        with self.session.atomic() as db:
            cfg=self._config(db)
            state_counts={r[0]:r[1] for r in db.execute('SELECT state,count(*) FROM stand_family_generation WHERE scope=? AND source=? AND operator_id=? GROUP BY state',self.key)}
            recent=[];cut=self.stand.flow._now()
            for g in db.execute('SELECT family,state,manifest_digest FROM stand_family_generation WHERE scope=? AND source=? AND operator_id=? ORDER BY family LIMIT ?',(*self.key,limit)):
                counts={r[0]+'.'+r[1]:r[2] for r in db.execute('SELECT lane,category,count(*) FROM stand_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=? GROUP BY lane,category',(*self.key,g['family']))}
                within=db.execute('SELECT count(*) FROM stand_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=? AND expires>?',(*self.key,g['family'],cut)).fetchone()[0]
                recent.append({'family':g['family'],'state':g['state'],'manifest_digest':g['manifest_digest'],'counts':counts,
                               'within_deadline':within,'expired_by_deadline':sum(counts.values())-within})
        return {'format':FORMAT,**self.identity,'enabled':bool(cfg and not cfg[4] and now()<cfg[0]['expires_at_epoch']),'policy_digest':cfg[1] if cfg else None,'cursor':cfg[3] if cfg else 0,'counters':cfg[5] if cfg else dict.fromkeys(COUNTERS,0),'family_states':state_counts,'families':recent,'model_calls':0,'task_authority':False,'publication_authority':False,'activation_authority':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--root',type=Path,required=True);p.add_argument('--runtime',type=Path)
    sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('approve');a.add_argument('--policy',type=Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--approve-synthetic-family-discovery',action='store_true')
    a=sub.add_parser('revoke');a.add_argument('--approve',action='store_true')
    a=sub.add_parser('tick');a.add_argument('--limit',type=int,required=True)
    a=sub.add_parser('freeze');a.add_argument('--family',required=True);a.add_argument('--approve-independent-freeze',action='store_true')
    a=sub.add_parser('status');a.add_argument('--limit',type=int,default=32)
    args=p.parse_args(argv)
    try:
        with RuntimeStand.open(args.root,runtime_binary=args.runtime) as stand:
            svc=FamilyEvidenceJournal(stand)
            if args.command=='approve':result=svc.install(_read_private(args.policy),args.sha256,authorize=args.approve_synthetic_family_discovery)
            elif args.command=='revoke':result=svc.revoke(authorize=args.approve)
            elif args.command=='tick':result=svc.tick(limit=args.limit)
            elif args.command=='freeze':result=svc.freeze(args.family,authorize=args.approve_independent_freeze)
            else:result=svc.status(limit=args.limit)
        print(js(result),flush=True);return 0
    except LearningError as e:print(js({'error':str(e)}),flush=True);return 1
    except Exception:print(js({'error':'learning.family_failed_closed'}),flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
