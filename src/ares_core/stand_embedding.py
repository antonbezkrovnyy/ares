"""Owner-operated bounded K01 metadata embedding case, separate K08 credential.

No automatic live query or training disclosure. A complete case provides an
offline semantic query and exact authorized catalog for a future parser task.
"""
from __future__ import annotations
import argparse, os, struct, time
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID
from .contracts import canonical_json, content_digest, digest_bytes, load_json, validate_id
from ._f04 import timestamp, ControlError
from .embedding_gateway import EmbeddingDeployment, EmbeddingGateway, EmbeddingMaterial
from .gateway import Limits, RoutePolicy, _limits
from .knowledge_search import (EmbeddingProfile, KnowledgeSearch, SQLiteVectors, MAX_INDEX,
                               _metadata_text, _text, SearchError, EMBEDDING_REQUEST_EXPLICIT)
from .parser_research import FrozenParserQuery
from .provider_https_transport import _key
from .runtime_stand import RuntimeStand, _private_dir
from .scheduler import Scheduler
from .stand_research import StandResearch, _read_private, _document
from .stand_learning import need, js, LearningError

FORMAT='ares.stand.embedding-case/1'
ENDPOINT='https://api.neuraldeep.ru/v1/embeddings'
MODEL='qwen3-embedding-4b'
SCHEMA="""CREATE TABLE IF NOT EXISTS stand_embedding_case(
scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,case_id TEXT NOT NULL,
body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,
PRIMARY KEY(scope,source,operator_id,case_id))"""
FIELDS=set('format scope source operator_id case_id account_id secret_version endpoint model model_revision dimensions timeout_seconds reserve_input_tokens included_plan_authorized input_price_per_million currency limits lease_seconds expires_at_ms query through documents'.split())

def now_ms():return time.time_ns()//1_000_000
def op(case,label):return str(UUID(hex=content_digest([case,label])[:32],version=4))
def deployment(p):
    return EmbeddingDeployment(EmbeddingProfile('embedding.'+p['account_id'],p['model'],p['model_revision'],p['dimensions']),
            p['endpoint'],'ARES_UNUSED_EMBEDDING_KEY','customer','customer_provider',p['currency'],
            p['input_price_per_million'],p['reserve_input_tokens'],p['timeout_seconds'],
            p['included_plan_authorized'],p['secret_version'],request_shape=p.get('request_shape',EMBEDDING_REQUEST_EXPLICIT))

class PinnedCatalog:
    """Only these exact owner-approved metadata projections, still live K01 ACL."""
    def __init__(self,reader,p):
        self.reader=reader;self.scope=reader.scope;self.through=p['through']
        self.docs={content_digest(x['ref']):x for x in p['documents']}
        need(len(self.docs)==len(p['documents']) and 0<=self.through<=reader.snapshot(),'embedding_catalog')
        self.rows()
    def snapshot(self):return self.through
    def get_metadata(self,ref):
        x=self.docs.get(content_digest(ref));need(x is not None and x['ref']==ref,'embedding_catalog_ref')
        e=self.reader.get_metadata(ref)
        need(e['ref']==ref and ref['scope']==self.scope and 0<e['ordinal']<=self.through
             and digest_bytes(_metadata_text(e).encode('utf-8'))==x['metadata_digest'],'embedding_catalog_changed')
        return e
    def rows(self):return sorted((self.get_metadata(x['ref']) for x in self.docs.values()),key=lambda e:e['ordinal'])
    def list_published(self,*,kind=None,domain=None,after=0,through=None,limit=50):
        horizon=self.through if through is None else through
        need(0<=horizon<=self.through,'embedding_catalog_snapshot')
        return [e for e in self.rows() if after<e['ordinal']<=horizon
                and (kind is None or e['ref']['kind']==kind) and (domain is None or e['ref']['domain']==domain)][:limit]
    def find(self,kind,id,*,domain=None,version=None):
        rows=[e for e in self.rows() if e['ref']['kind']==kind and e['ref']['id']==id and
              (domain is None or e['ref']['domain']==domain) and (version is None or e['ref']['version']==version)]
        return rows[-1] if rows else None
    def read(self,ref):
        self.get_metadata(ref)
        return self.reader.read(ref)

class StandEmbedding:
    def __init__(self,stand):
        self.stand=stand;self.session=stand.session
        self.identity={'scope':stand.scope,'source':stand.source,'operator_id':stand.operator_id}
        self.key=(self.session.scope_key,stand.source,stand.operator_id)
        self.root=stand.root/'embedding'
        self.session.authorize('embedding.case.journal')
        with self.session.atomic() as db:db.execute(SCHEMA)
    def _row(self,db,cid):
        validate_id(cid)
        r=db.execute('SELECT * FROM stand_embedding_case WHERE scope=? AND source=? AND operator_id=? AND case_id=?',(*self.key,cid)).fetchone()
        if r is None:return None
        p,v=load_json(r['body']),load_json(r['receipt'])
        need(content_digest(p)==r['digest'] and content_digest(v)==r['receipt_digest'] and p['case_id']==cid
             and all(p[k]==x for k,x in self.identity.items()),'embedding_case_integrity')
        return p,v,r['file_sha']
    def _get(self,cid):
        with self.session.atomic() as db:r=self._row(db,cid)
        need(r is not None,'embedding_case_missing');return r
    def _save(self,p,before,**changes):
        v={**before,**changes}
        with self.session.atomic() as db:
            r=self._row(db,p['case_id']);need(r is not None and r[0]==p and r[1]==before,'embedding_case_changed')
            db.execute('UPDATE stand_embedding_case SET receipt=?,receipt_digest=? WHERE scope=? AND source=? AND operator_id=? AND case_id=?',
                       (js(v),content_digest(v),*self.key,p['case_id']))
        return v
    def _validate(self,p):
        need(type(p) is dict and set(p)==FIELDS and p['format']==FORMAT and all(p[k]==x for k,x in self.identity.items())
             and p['endpoint']==ENDPOINT and p['model']==MODEL,'embedding_case_identity')
        for k in ('case_id','account_id','secret_version'):validate_id(p[k])
        cfg=deployment(p);q=_text(p['query'],512);cfg.check_input_bound(q)
        need(type(p['through']) is int and p['through']>0 and type(p['documents']) is list and
             1<=len(p['documents'])<=MAX_INDEX and type(p['lease_seconds']) is int and
             cfg.timeout_seconds*(len(p['documents'])+1)<p['lease_seconds']<=86400 and
             type(p['expires_at_ms']) is int and now_ms()<p['expires_at_ms'],'embedding_case_bounds')
        for x in p['documents']:
            need(type(x) is dict and set(x)=={'ref','metadata_digest'} and type(x['metadata_digest']) is str
                 and len(x['metadata_digest'])==64,'embedding_case_document')
        lim=Limits(**p['limits']);_limits(lim)
        need(lim.max_concurrent>=1 and lim.max_calls>=len(p['documents'])+1 and
             lim.max_input_tokens>=cfg.reserve_input_tokens*(len(p['documents'])+1) and lim.max_output_tokens==0 and
             lim.max_cost['currency']==cfg.currency,'embedding_case_budget')
        return cfg,lim
    def approve(self,body,sha,*,authorize):
        need(authorize is True,'embedding_case_approval');self.session.authorize('embedding.case.approve')
        p=_document(body,sha);cfg,_=self._validate(p)
        with StandResearch(self.stand,existing_knowledge=True) as svc:
            cat=PinnedCatalog(svc.reader,p)
            for e in cat.rows():cfg.check_input_bound(_metadata_text(e))
        v={'state':'approved','task_id':None,'query_digest':None,
           'written':0,'reused':0,'hits':[],'reason':None}
        with self.session.atomic() as db:
            old=self._row(db,p['case_id'])
            if old:need(old[0]==p and old[2]==sha,'embedding_case_conflict')
            else:db.execute('INSERT INTO stand_embedding_case VALUES(?,?,?,?,?,?,?,?,?)',
                        (*self.key,p['case_id'],js(p),content_digest(p),sha,js(v),content_digest(v)))
        return self.status(p['case_id'])
    def status(self,cid):
        p,v,_=self._get(cid)
        return {'format':FORMAT,**self.identity,'case_id':cid,'case_digest':content_digest(p),'state':v['state'],
                'task_id':v['task_id'],'document_count':len(p['documents']),'written':v['written'],'reused':v['reused'],
                'query_digest':v['query_digest'],'hits':v['hits'],'reason':v['reason'],
                'provider':p['model'],'secret_version':p['secret_version'],'external_dispatch_automatic':False}
    def revoke(self,cid,*,authorize):
        need(authorize is True,'embedding_case_approval');self.session.authorize('embedding.case.revoke')
        p,v,_=self._get(cid)
        if v['state']!='revoked':self._save(p,v,state='revoked',reason='owner_revoked')
        return self.status(cid)
    def _limits(self,gateway,cfg,lim):
        with self.session.atomic() as db:
            for dim,key in (('tenant',self.stand.scope['tenant_id']),('payer','customer')):
                r=db.execute('SELECT body FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?',
                             (gateway.installation,dim,gateway._bucket(dim,key))).fetchone()
                need(r is not None,'embedding_shared_quota_missing')
                # F04 itself checks remaining shared limits per dispatch; never widen them.
                need(load_json(r[0])['max_cost']['currency']==cfg.currency,'embedding_shared_quota_currency')
            r=db.execute('SELECT body FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?',
                         (gateway.installation,'provider',gateway._bucket('provider',cfg.profile.provider))).fetchone()
            if r is None:gateway.set_limits('provider',cfg.profile.provider,lim,expected_revision=0)
            else:need(load_json(r[0])==asdict(lim),'embedding_provider_quota_conflict')
    def run(self,cid,secret_directory,*,authorize):
        need(authorize is True,'embedding_case_approval');self.session.authorize('embedding.case.run')
        p,v,_=self._get(cid)
        if v['state']=='running':
            self._save(p,v,state='needs_reconcile',reason='lost_or_unconfirmed_case');return self.status(cid)
        if v['state']!='approved':return self.status(cid)
        cfg,lim=self._validate(p);reader=lambda:_key(Path(secret_directory),p['secret_version'],4096)
        cfg.check_credential(reader)
        self.root.mkdir(mode=0o700,exist_ok=True);_private_dir(self.root)
        with StandResearch(self.stand,existing_knowledge=True) as svc, EmbeddingMaterial(self.root/'material.db') as mat, SQLiteVectors(self.root/'vectors.db') as cache:
            cat=PinnedCatalog(svc.reader,p)
            for e in cat.rows():cfg.check_input_bound(_metadata_text(e))
            sch=Scheduler(self.session,{'embedding':1})
            service=EmbeddingGateway(self.session,sch,cat,mat,cfg,allowed_endpoints=(cfg.endpoint,),platform_admin=True,credential_reader=reader)
            self._limits(service.gateway,cfg,lim)
            ttl=min(p['lease_seconds'],(p['expires_at_ms']-now_ms())//1000)
            need(ttl>cfg.timeout_seconds*(len(p['documents'])+1),'embedding_case_expiry')
            tid=op(cid,'task')
            v=self._save(p,v,state='running',task_id=tid)
            try:
                route=service.gateway.install_route(RoutePolicy(op(cid,'route'),'parser',cfg.profile.provider,cfg.profile.model,
                   'customer_provider','customer',('synthetic',),lim,customer_authorized=True))
                task=self.session.create_task(tid,owner_domain='parser',kind='semantic_index',operation_id=op(cid,'create'))
                task=self.session.transition_task(tid,'READY',expected_revision=task['revision'],operation_id=op(cid,'ready'))
                a=sch.start(tid,op(cid,'attempt'),expected_revision=task['revision'],operation_id=op(cid,'admit'),
                            resource_class='embedding',ttl_seconds=ttl)
                port=service.bind(a['admission_id'],route)
                until=min(a['expires_at'],timestamp(datetime.fromtimestamp(p['expires_at_ms']/1000,tz=timezone.utc)))
                def live():
                    current=self._get(cid)
                    need(current[0]==p and current[1]==v and now_ms()<p['expires_at_ms'],'embedding_case_changed')
                    cat.rows();return True
                search=KnowledgeSearch(cat,vectors=cache,embedder=port)
                for e in cat.rows():
                    live();service.approve_document(port,e['ref'],confirmed_synthetic=True,available_until=until)
                q=service.approve_query(port,p['query'],confirmed_synthetic=True,available_until=until)
                # The actual scoped K08 port owns every effect. Every index write
                # is also live-authorized against K01 by KnowledgeSearch.
                live();idx=search.index(scan_limit=len(p['documents']),through=p['through'])
                live();vec=tuple(port.encode_checked(q.pin,p['query'],live))
                page=KnowledgeSearch(cat,vectors=cache,profile=cfg.profile).semantic_by_vector(p['query'],q.pin,vec,scan_limit=len(p['documents']),through=p['through'])
                live();raw=struct.pack(f'<{len(vec)}d',*vec)
                path=self.root/('query.'+cid+'.bin')
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
                fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
                try:os.fsync(fd)
                finally:os.close(fd)
                v=self._save(p,v,state='complete',written=idx.written,reused=idx.reused,
                             query_digest=digest_bytes(raw),hits=[{'ref':h.ref,'score':format(h.score,'.17g')} for h in page.hits])
            except Exception:
                v=self._save(p,v,state='needs_reconcile',reason='embedding_effect_unconfirmed')
            finally:
                # The administrative embedding attempt is not domain validation.
                # Preserve effect ledger; release only the owned task's execution slot.
                try:
                    task=self.session.get_task(tid)
                    if task['state'] not in ('CANCELLED','SUCCEEDED','FAILED','REJECTED'):
                        self.session.transition_task(tid,'CANCELLED',expected_revision=task['revision'],operation_id=op(cid,'close'),reason_code='embedding.operator_case_closed')
                    sch.refresh(tid)
                except Exception:pass
        return self.status(cid)
    @contextmanager
    def frozen(self,cid):
        """No provider call; same exact approved K01 snapshot and local query pin."""
        p,v,_=self._get(cid);cfg,_=self._validate(p)
        need(v['state']=='complete' and type(v['query_digest']) is str,'embedding_case_unavailable')
        raw=_read_private(self.root/('query.'+cid+'.bin'));need(digest_bytes(raw)==v['query_digest'] and len(raw)==8*cfg.profile.dimensions,'embedding_query_integrity')
        with StandResearch(self.stand,existing_knowledge=True) as svc, SQLiteVectors(self.root/'vectors.db') as cache:
            cat=PinnedCatalog(svc._actor('parser','researcher'),p);search=KnowledgeSearch(cat,vectors=cache,profile=cfg.profile)
            pin=search.query_pin(p['query'])
            yield cat,FrozenParserQuery(p['query'],pin,struct.unpack(f'<{cfg.profile.dimensions}d',raw),cache)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--root',type=Path,required=True);p.add_argument('--runtime',type=Path)
    sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('approve');a.add_argument('--policy',type=Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--approve-synthetic-metadata-and-query-egress',action='store_true',required=True)
    r=sub.add_parser('run');r.add_argument('case_id');r.add_argument('--secret-directory',type=Path,required=True);r.add_argument('--approve-embedding-dispatch',action='store_true',required=True)
    s=sub.add_parser('status');s.add_argument('case_id')
    l=sub.add_parser('enable-live');l.add_argument('case_id');l.add_argument('--approve-live-structural-query-egress',action='store_true',required=True)
    x=sub.add_parser('revoke');x.add_argument('case_id');x.add_argument('--approve-revoke',action='store_true',required=True)
    a=p.parse_args(argv)
    try:
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
            svc=StandEmbedding(stand)
            if a.command=='approve':result=svc.approve(_read_private(a.policy),a.sha256,authorize=a.approve_synthetic_metadata_and_query_egress)
            elif a.command=='run':result=svc.run(a.case_id,a.secret_directory,authorize=a.approve_embedding_dispatch)
            elif a.command=='enable-live':
                from .stand_live_semantic import enable
                result=enable(stand,a.case_id,authorize=a.approve_live_structural_query_egress)
            elif a.command=='revoke':result=svc.revoke(a.case_id,authorize=a.approve_revoke)
            else:result=svc.status(a.case_id)
            print(canonical_json(result).decode());return 0 if result.get('state')!='needs_reconcile' else 1
    except Exception:
        print('embedding.case_refused_or_unavailable',file=__import__('sys').stderr);return 1
if __name__=='__main__':raise SystemExit(main())
