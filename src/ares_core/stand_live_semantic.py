"""Opt-in per-occurrence semantic query over a reviewed K01 metadata index.
No embedding of raw values; existing shared NeuralDeep permit and F04 ledgers.
"""
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import json, os, re, time
from pathlib import Path
from uuid import UUID,uuid5
from .contracts import canonical_json,content_digest,digest_bytes,load_json
from ._f04 import timestamp
from .embedding_gateway import EmbeddingGateway,EmbeddingMaterial
from .gateway import Limits,RoutePolicy,_wire
from .knowledge_search import KnowledgeSearch,SQLiteVectors
from .parser_research import DeferredParserQuery
from .provider_egress_gate import ProviderEgressGate,resource,_deadline_ms
from .provider_https_transport import _key
from .runtime_stand import RuntimeStand,_private_dir
from .scheduler import Scheduler
from .stand_embedding import PinnedCatalog,deployment,op
from .stand_knowledge_backend import open_registry
from .stand_learning import need
from .stand_research import _read_private

FORMAT='ares.stand.live-semantic/1'
CONFIG='live-policy.json'

def structural_query(source,raw):
    """Deterministic bounded shape; no values or raw log copied to the query."""
    keys=[];kind='text';signature=[]
    try:
        value=json.loads(raw)
        if type(value) is dict:
            kind='json-object';keys=[k for k in value if type(k) is str and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]{0,47}',k)]
    except (ValueError,TypeError):pass
    if kind=='text':
        keys=re.findall(r'(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]{0,47})\s*=',raw)
        if keys:kind='key-value'
        signature=re.findall(r'%[A-Z][A-Z0-9]{0,15}-[0-7]-[0-9]{3,8}(?=:|\s|$)',raw)
    terms=['source '+source,'format '+kind]
    for key in sorted(set(keys))[:32]:
        if len(' '.join(terms))+len(key)+8>430:break
        terms.append('field '+key)
    for sig in sorted(set(signature))[:2]:
        if len(' '.join(terms))+len(sig)+8<=480:terms.append('event '+sig)
    return ' '.join(terms)

def _gate(stand):
    def denied(*_):return None
    return ProviderEgressGate(stand.session,source=stand.source,operator_id=stand.operator_id,origin_reader=denied,grant_reader=denied,context_reader=denied)

def _case(stand,cid):
    with stand.session.atomic() as db:
        r=db.execute('SELECT body,digest,receipt,receipt_digest FROM stand_embedding_case WHERE scope=? AND source=? AND operator_id=? AND case_id=?',
                     (stand.session.scope_key,stand.source,stand.operator_id,cid)).fetchone()
    need(r is not None,'live_semantic_case_missing');p,v=load_json(r[0]),load_json(r[2])
    need(content_digest(p)==r[1] and content_digest(v)==r[3] and v['state']=='complete' and p['case_id']==cid and
         all(p[k]==getattr(stand,k) for k in ('scope','source','operator_id')) and time.time_ns()//1000000<p['expires_at_ms'],'live_semantic_case_inactive')
    return p,r[1]

def enable(stand,cid,*,authorize):
    need(type(stand) is RuntimeStand and authorize is True,'live_semantic_approval');stand.session.authorize('embedding.live.enable')
    p,d=_case(stand,cid);gate=_gate(stand)
    with stand.session.atomic() as db:chat,_,cd,_,_=gate._current(db)
    need(p['secret_version']!=chat['secret_version'] and p['endpoint']=='https://api.neuraldeep.ru/v1/embeddings','live_semantic_distinct_secret')
    root=stand.root/'embedding';_private_dir(root);_key(root/'secrets',p['secret_version'],4096)
    doc={'format':FORMAT,'scope':stand.scope,'source':stand.source,'operator_id':stand.operator_id,'case_id':cid,'case_digest':d,
         'chat_policy_digest':cd,'group_account_id':chat['account_id']}
    path=root/CONFIG;body=canonical_json(doc)
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(body);f.flush();os.fsync(f.fileno())
    except FileExistsError:need(_read_private(path)==body,'live_semantic_policy_conflict')
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    return {'enabled':True,'policy_digest':content_digest(doc),'case_id':cid}

class SharedPermit:
    """Conservative one-shot rate reservation in existing chat group ledger.
    Count until request deadline + one minute; no undercount after a crash.
    F04 shared provider bucket supplies the concurrent limit separately.
    """
    def __init__(self,gate,doc):self.gate=gate;self.doc=doc
    def __call__(self,r):
        g=self.gate
        with g.session.atomic() as db:
            p,plan,d,_,_=g._current(db);a=g._account(db,p);now=g._now()
            need(d==self.doc['chat_policy_digest'] and p['account_id']==self.doc['group_account_id'] and r.route_kind==p['route_kind'] and r.payer==p['payer'],'live_semantic_rate_binding')
            end=_deadline_ms(r.deadline);need(now<end,'live_semantic_deadline')
            old=db.execute('SELECT 1 FROM provider_egress_rate_permit WHERE scope=? AND call_id=?',(g.key[0],r.call_id)).fetchone()
            need(old is None,'live_semantic_rate_claimed')
            db.execute('DELETE FROM provider_egress_rate_permit WHERE installation=? AND account_id=? AND expires_at_ms<=?',(g.installation,p['account_id'],now))
            if g._rate(db,p,plan,a,now)>0:return False
            db.execute('INSERT INTO provider_egress_rate_permit VALUES(?,?,?,?,?,?,?)',(g.installation,p['account_id'],g.key[0],r.call_id,d,content_digest(_wire(r)),end+60000))
            return True

class LiveSemantic:
    def __init__(self,stand,raw,claim):
        self.stand=stand;self.claim=claim;self.root=stand.root/'embedding';self.registry=self.cache=None;self.vec=None;self.parser_task=None;self.query_task_id=op(claim['claim_id'],'embedding-query')
        self.doc=load_json(_read_private(self.root/CONFIG));need(type(self.doc) is dict and set(self.doc)=={'format','scope','source','operator_id','case_id','case_digest','chat_policy_digest','group_account_id'} and self.doc['format']==FORMAT and all(self.doc[k]==getattr(stand,k) for k in ('scope','source','operator_id')),'live_semantic_policy')
        self.p,d=_case(stand,self.doc['case_id']);need(d==self.doc['case_digest'],'live_semantic_case_binding')
        self.gate=_gate(stand);self.cfg=replace(deployment(self.p),shared_resource_key=resource(self.doc['group_account_id']),data_category='live_raw_teaching')
        self.query=structural_query(stand.source,raw);self.cfg.check_input_bound(self.query)
        try:
            self.registry=open_registry(stand,None,require_existing=True)
            ident=str(uuid5(UUID(stand.operator_id),'research/parser/researcher'))
            self.catalog=PinnedCatalog(self.registry.session(stand.scope,ident,roles=('researcher',),domain='parser'),self.p)
            self.cache=SQLiteVectors(self.root/'vectors.db',readonly=True)
            search=KnowledgeSearch(self.catalog,vectors=self.cache,profile=self.cfg.profile)
            self.pin=search.query_pin(self.query);self.current()
            self.semantic=DeferredParserQuery(self.query,self.pin,self.cache,self.readback,content_digest(self.doc))
        except BaseException:self.close();raise
    def current(self):
        need(load_json(_read_private(self.root/CONFIG))==self.doc and _case(self.stand,self.doc['case_id'])[1]==self.doc['case_digest'],'live_semantic_policy_changed')
        with self.gate.session.atomic() as db:p,_,d,_,_=self.gate._current(db)
        need(d==self.doc['chat_policy_digest'] and p['account_id']==self.doc['group_account_id'] and p['secret_version']!=self.p['secret_version'],'live_semantic_group_changed')
        self.catalog.rows();return True
    def readback(self,task,pin):
        self.current();need(task==self.parser_task and pin==self.pin and self.vec is not None,'live_semantic_query_unavailable');return self.vec
    def close(self):
        if self.cache is not None:self.cache.close();self.cache=None
        if self.registry is not None:self.registry.close();self.registry=None
    def material_for(self,kind,tid):return EmbeddingMaterial(self.root/('live-'+kind+'.'+tid+'.db'))
    def dispatch(self,parser_task,*,current,until):
        self.parser_task=parser_task;self.current();need(current() is not False,'live_semantic_source_changed')
        s=self.stand.session;cfg=self.cfg;tid=self.query_task_id
        # Per-claim K08 material; no new shared query receipt database.
        with self.material_for('query',tid) as mat:
            reader=lambda:_key(self.root/'secrets',self.p['secret_version'],4096)
            sch=Scheduler(s,{'embedding':1});svc=EmbeddingGateway(s,sch,self.catalog,mat,cfg,allowed_endpoints=(cfg.endpoint,),platform_admin=True,credential_reader=reader,before_intent=SharedPermit(self.gate,self.doc))
            ttl=min(self.p['lease_seconds'],int((datetime.fromisoformat(until.replace('Z','+00:00'))-datetime.now(timezone.utc)).total_seconds()),(self.p['expires_at_ms']-time.time_ns()//1000000)//1000)
            need(ttl>cfg.timeout_seconds,'live_semantic_deadline')
            lim=Limits(1,1,cfg.reserve_input_tokens,0,cfg.cost(cfg.reserve_input_tokens))
            route=svc.gateway.install_route(RoutePolicy(op(tid,'route'),'parser',cfg.resource_key,cfg.profile.model,'customer_provider','customer',('live_raw_teaching',),lim,require_redaction=False,customer_authorized=True))
            task=s.create_task(tid,owner_domain='parser',kind='semantic_query',operation_id=op(tid,'create'))
            try:
                task=s.transition_task(tid,'READY',expected_revision=task['revision'],operation_id=op(tid,'ready'))
                admission=sch.start(tid,op(tid,'attempt'),expected_revision=task['revision'],operation_id=op(tid,'admit'),resource_class='embedding',ttl_seconds=ttl)
                port=svc.bind(admission['admission_id'],route)
                q=svc.approve_live_query(port,self.query,authorize_live=True,available_until=admission['expires_at'])
                need(q.pin==self.pin,'live_semantic_query_pin')
                def live():return self.current() and current() is not False
                self.vec=tuple(port.encode_checked(self.pin,self.query,live));return True
            finally:
                try:
                    task=s.get_task(tid);s.transition_task(tid,'CANCELLED',expected_revision=task['revision'],operation_id=op(tid,'close'),reason_code='embedding.operator_case_closed');sch.refresh(tid)
                except Exception:pass

def for_task(stand,raw,claim,catalog_plan=None):
    from .stand_embedding_auto import CONFIG as AUTO
    if os.path.lexists(stand.root/'embedding'/AUTO):
        from .stand_live_semantic_auto import AutoSemantic
        need(type(catalog_plan) is dict,'embedding_auto_catalog_pin')
        return AutoSemantic(stand,raw,claim,catalog_plan) if catalog_plan['documents'] else None
    path=stand.root/'embedding'/CONFIG
    if not os.path.lexists(path):return None
    return LiveSemantic(stand,raw,claim)

def configured_digest(stand):
    from .stand_embedding_auto import CONFIG as AUTO,read_policy
    if os.path.lexists(stand.root/'embedding'/AUTO):return content_digest(read_policy(stand))
    path=stand.root/'embedding'/CONFIG
    return content_digest(load_json(_read_private(path))) if os.path.lexists(path) else None
