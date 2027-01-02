"""PG installed-mode embedding authority. Existing F04, K08, K01; no SQLite business fallback."""
from dataclasses import replace
from datetime import datetime,timezone,timedelta
from pathlib import Path
from uuid import UUID,uuid4,uuid5
import re,time,os
from .contracts import canonical_json,content_digest,digest_bytes,load_json,MAX_INT
from .postgres import PostgreSQLStateStore
from .postgres_control_binding import verify_binding
from .postgres_occurrence_queue import require,_KEYS
from .postgres_live_https import current_route,_gate,_account,SECRET
from .stand_embedding import deployment,ENDPOINT,MODEL,op
from .stand_live_semantic import SharedPermit,structural_query
from .stand_live_semantic_auto import AutoSemantic,AutoCatalog
from .stand_embedding_auto import DIMENSIONS,CONTEXT
from .postgres_embedding_material import PostgreSQLEmbeddingMaterial
from .stand_live_service import write_once
from .runtime_stand import _private_dir
from .provider_https_transport import _key
from .provider_egress_gate import resource
from .knowledge_registry import PostgreSQLKnowledgeRegistry
from .knowledge_search import SQLiteVectors,KnowledgeSearch,_metadata_text,EMBEDDING_REQUEST_NEURALDEEP_MINIMAL,NEURALDEEP_MINIMAL_REVISION
from .parser_research import DeferredParserQuery
from .embedding_gateway import EmbeddingGateway
from .scheduler import Scheduler
from .stand_learning import now
from ._f04 import timestamp
from types import SimpleNamespace
LEGACY_FORMAT='ares.pg.live-embedding/1'
FORMAT='ares.pg.live-embedding/2'
DIR='embedding-pg-v2'
LEGACY_FIELDS=set('format scope source operator_id runtime_stream_id binding_id k01_binding account_id secret_version endpoint model model_revision dimensions timeout_seconds reserve_input_tokens included_plan_authorized input_price_per_million currency lease_seconds expires_at_ms chat_policy_digest group_account_id'.split())
FIELDS=LEGACY_FIELDS|{'request_shape'}

def k01_registry(q,expected=None):
    """Fixed K01 app credential and exact existing PG binding, never local marker."""
    from .stand_pg_compose import dsn,SCHEMA
    registry=PostgreSQLKnowledgeRegistry(dsn('app'),schema=SCHEMA)
    try:
        with registry._tx() as db:row=db.execute('SELECT digest,body FROM k01_stand_binding WHERE scope=?',(q.session.scope_key,)).fetchone()
        require(row is not None,'embedding_k01_binding')
        b=load_json(row[1]);require(content_digest(b)==row[0] and b['scope']==q.scope and b['source']==q.source and b['operator_id']==q.operator and (expected is None or expected==b),'embedding_k01_binding')
        registry._stand_binding(b)
        identity=str(uuid5(UUID(q.operator),'research/parser/researcher'))
        return registry,registry.session(q.scope,identity,roles=('researcher',),domain='parser'),b
    except BaseException:registry.close();raise
def policy(q,d):
    with q.session._native_occurrence_atomic() as db:
        row=db.execute('SELECT body,digest FROM p4_embedding_policy WHERE '+_KEYS,q.key).fetchone()
    if row is None:return None
    p=load_json(row[0]);require(type(p) is dict and content_digest(p)==row[1],'embedding_policy_binding')
    legacy=set(p)==LEGACY_FIELDS and p['format']==LEGACY_FORMAT and p['model_revision']=='neuraldeep-advertised-2560-v1'
    current=set(p)==FIELDS and p['format']==FORMAT and p['model_revision']==NEURALDEEP_MINIMAL_REVISION and p['request_shape']==EMBEDDING_REQUEST_NEURALDEEP_MINIMAL
    require((legacy or current) and all(p[k]==d[k] for k in ('scope','source','operator_id','runtime_stream_id','binding_id')) and p['endpoint']==ENDPOINT and p['model']==MODEL and p['dimensions']==DIMENSIONS and p['reserve_input_tokens']==CONTEXT,'embedding_policy_binding')
    deployment(p);return p

def active_policy(q,d):
    p=policy(q,d)
    # Old immutable explicit-body authority remains readable but cannot
    # dispatch, be silently reprovisioned, or reuse its old vector cache.
    require(p is None or p['format']==FORMAT,'embedding_legacy_profile_requires_migration')
    return p
def provision(root,store,key,*,expires_at_epoch,timeout_seconds,lease_seconds,authorize):
    require(type(store) is PostgreSQLStateStore and authorize is True and type(key) is bytes and re.fullmatch(rb'[!-~]+\n?',key) is not None and 0<len(key.rstrip(b'\n'))<=4095,'embedding_approval')
    d,q,gate,chat,https,_=current_route(root,store)
    require(chat['included_plan_authorized'] is True and type(expires_at_epoch) is int and now()<expires_at_epoch<=min(chat['expires_at_ms'],https['expires_at_ms'])//1000 and type(timeout_seconds) is int and type(lease_seconds) is int and 0<timeout_seconds<lease_seconds<=86400,'embedding_budget')
    old=active_policy(q,d)
    require(_key(Path(root)/SECRET,chat['secret_version'],4096)!=key.rstrip(b'\n').decode(),'embedding_distinct_secret')
    registry,reader,binding=k01_registry(q)
    try:through=reader.snapshot()
    finally:registry.close()
    cd=content_digest(chat);version=op([d['binding_id'],cd,EMBEDDING_REQUEST_NEURALDEEP_MINIMAL],'embedding-key');account=op([d['binding_id'],cd],'embedding-account')
    p={'format':FORMAT,**{k:d[k] for k in ('scope','source','operator_id','runtime_stream_id','binding_id')},'k01_binding':binding,'account_id':account,'secret_version':version,'endpoint':ENDPOINT,'model':MODEL,'model_revision':NEURALDEEP_MINIMAL_REVISION,'request_shape':EMBEDDING_REQUEST_NEURALDEEP_MINIMAL,'dimensions':DIMENSIONS,'timeout_seconds':timeout_seconds,'reserve_input_tokens':CONTEXT,'included_plan_authorized':True,'input_price_per_million':'0','currency':'USD','lease_seconds':lease_seconds,'expires_at_ms':expires_at_epoch*1000,'chat_policy_digest':cd,'group_account_id':chat['account_id']}
    require(old is None or old==p,'embedding_policy_conflict');deployment(p)
    folder=Path(root)/DIR;folder.mkdir(mode=0o700,exist_ok=True);_private_dir(folder);keys=folder/'secrets';keys.mkdir(mode=0o700,exist_ok=True);_private_dir(keys)
    write_once(keys/(version+'.key'),key.rstrip(b'\n')+b'\n');_key(keys,version,4096)
    with SQLiteVectors(folder/'vectors.db'):pass
    with q.session._native_occurrence_atomic() as db:
        # Business authority is the PG row; filesystem only holds separate key and derived vectors.
        db.execute('INSERT INTO p4_embedding_policy VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT(scope,stream,source,operator_id) DO NOTHING',(*q.key,canonical_json(p).decode(),content_digest(p)))
        require(policy(q,d)==p,'embedding_policy_conflict')
    return {'configured':True,'authority':'postgresql','model':MODEL,'dimensions':DIMENSIONS,'catalog_through':through,'provider_calls_added_by_command':0,'profile_source':'provider_protocol_observed_2560','request_shape':p['request_shape'],'model_revision':p['model_revision']}

class PGEmbedding(AutoSemantic):
    def __init__(self,root,store,q,d,p,raw,claim):
        require(p['format']==FORMAT,'embedding_legacy_profile_requires_migration')
        self.store=store;self.queue=q;self.binding=d;self.doc=p;self.claim=claim;self.root=Path(root)/DIR
        self.stand=SimpleNamespace(session=q.session,scope=q.scope,source=q.source,operator_id=q.operator,root=Path(root))
        self.registry=self.cache=None;self.vec=None;self.parser_task=None
        self.query_task_id=op(claim['claim_id'],'pg-embedding-query')
        self.gate=_gate(q);self.cfg=replace(deployment(p),shared_resource_key=resource(p['group_account_id']),data_category='live_raw_teaching')
        self.query=structural_query(q.source,raw);self.cfg.check_input_bound(self.query)
        try:
            self.registry,reader,_=k01_registry(q,p['k01_binding']);through=reader.snapshot()
            first=reader.list_published(domain='parser',after=0,through=through,limit=1)
            docs=[{'ref':x['ref'],'metadata_digest':digest_bytes(_metadata_text(x).encode())} for x in first]
            self.p={**p,'through':through,'documents':docs};self.catalog=AutoCatalog(reader,self.p)
            self.cache=SQLiteVectors(self.root/'vectors.db',readonly=True);self.search=KnowledgeSearch(self.catalog,vectors=self.cache,profile=self.cfg.profile)
            self.pin=self.search.query_pin(self.query);self.current()
            self.semantic=DeferredParserQuery(self.query,self.pin,self.cache,self.readback,content_digest(self.p))
        except BaseException:self.close();raise
    def current(self):
        d,q,_,chat,_,_=current_route(self.stand.root,self.store)
        require(d==self.binding and q.key==self.queue.key and active_policy(q,d)==self.doc and content_digest(chat)==self.doc['chat_policy_digest'] and chat['account_id']==self.doc['group_account_id'] and chat['secret_version']!=self.doc['secret_version'] and now()*1000<self.doc['expires_at_ms'],'embedding_binding_changed')
        self.registry._stand_binding(self.doc['k01_binding']);self.catalog.validate();return True
    def material_for(self,kind,tid):
        return PostgreSQLEmbeddingMaterial(self.queue.session)
    def initialize_account(self):
        # Same provider/tenant/payer buckets as actual PG chat route, including
        # first index without any occurrence or earlier chat dispatch.
        scheduler=Scheduler(self.queue.session,{'embedding':1})
        svc=EmbeddingGateway(self.queue.session,scheduler,self.catalog,PostgreSQLEmbeddingMaterial(self.queue.session),self.cfg,allowed_endpoints=(self.cfg.endpoint,),platform_admin=True,credential_reader=lambda:_key(self.root/'secrets',self.doc['secret_version'],4096),before_intent=SharedPermit(self.gate,self.doc))
        _,_,_,chat,_,_=current_route(self.stand.root,self.store);_account(self.queue.session,svc.gateway,chat)
    def dispatch(self,parser_task,*,current,until):
        self.initialize_account()
        return super().dispatch(parser_task,current=current,until=until)

def for_claim(root,store,q,raw,claim):
    require(type(store) is PostgreSQLStateStore,'embedding_pg_required')
    d,_,actual=verify_binding(root,store);require(actual.key==q.key,'embedding_scope')
    p=active_policy(q,d)
    if p is None:return None
    ctx=PGEmbedding(root,store,q,d,p,raw,claim)
    if not ctx.p['documents']:ctx.close();return None
    return ctx

def index_tick(root,store,stop,completed_through=None):
    require(type(store) is PostgreSQLStateStore,'embedding_pg_required')
    d,_,q=verify_binding(root,store);p=active_policy(q,d)
    if p is None or stop.is_set():return None
    ctx=PGEmbedding(root,store,q,d,p,'',{'claim_id':str(uuid4())})
    try:
        through=ctx.p['through']
        if through==completed_through or not ctx.p['documents']:return through
        ctx.initialize_account()
        until=timestamp(min(datetime.now(timezone.utc)+timedelta(seconds=p['lease_seconds']),datetime.fromtimestamp(p['expires_at_ms']/1000,tz=timezone.utc)))
        return through if ctx.index_missing(current=lambda:not stop.is_set(),until=until) else None
    finally:ctx.close()
