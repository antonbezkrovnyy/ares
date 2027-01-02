"""Live incremental K01 metadata semantic lookup, pinned before detached dispatch."""
from dataclasses import replace
from datetime import datetime,timezone
from uuid import UUID,uuid5
import time,os,fcntl
from .contracts import content_digest,digest_bytes
from .stand_embedding import PinnedCatalog,deployment,op
from .stand_embedding_auto import CONFIG,read_policy
from .stand_live_semantic import LiveSemantic,SharedPermit,_gate,structural_query
from .stand_knowledge_backend import open_registry
from .stand_learning import need
from .knowledge_search import KnowledgeSearch,SQLiteVectors,_metadata_text,MAX_SCAN,MAX_INDEX
from .parser_research import DeferredParserQuery
from .provider_egress_gate import resource
from .provider_https_transport import _key
from .embedding_gateway import EmbeddingMaterial,EmbeddingGateway
from .gateway import Limits,RoutePolicy
from .scheduler import Scheduler

def catalog_for(s):
    registry=open_registry(s,None,require_existing=True)
    identity=str(uuid5(UUID(s.operator_id),'research/parser/researcher'))
    return registry,registry.session(s.scope,identity,roles=('researcher',),domain='parser')
def plan(s):
    if not os.path.lexists(s.root/'embedding'/CONFIG):return None
    read_policy(s);registry,reader=catalog_for(s)
    try:
        through=reader.snapshot()
        first=reader.list_published(domain='parser',after=0,through=through,limit=1)
        # Ordinal-bounded immutable K01 snapshot is the membership fence. The
        # first exact reference proves nonempty without storing the whole index.
        docs=[{'ref':x['ref'],'metadata_digest':digest_bytes(_metadata_text(x).encode())} for x in first]
        return {'through':through,'documents':docs}
    finally:registry.close()

class AutoCatalog:
    def __init__(self,reader,p):
        self.reader=reader;self.scope=reader.scope;self.through=p['through']
        self.validate()
        for item in p['documents']:
            need(digest_bytes(_metadata_text(self.get_metadata(item['ref'])).encode())==item['metadata_digest'],'embedding_auto_first_ref')
    def validate(self):
        need(type(self.through) is int and 0<=self.through<=self.reader.snapshot(),'embedding_auto_snapshot')
    def snapshot(self):self.validate();return self.through
    def get_metadata(self,ref):
        need(ref['scope']==self.scope and ref['domain']=='parser','embedding_auto_scope')
        e=self.reader.get_metadata(ref);need(e['ref']==ref and 0<e['ordinal']<=self.through,'embedding_auto_ref');return e
    def list_published(self,*,kind=None,domain=None,after=0,through=None,limit=50):
        self.validate();h=self.through if through is None else through
        need(type(h) is int and 0<=h<=self.through,'embedding_auto_snapshot')
        if domain not in (None,'parser'):return []
        rows=self.reader.list_published(kind=kind,domain='parser',after=after,through=h,limit=limit)
        need(all(x['ref']['scope']==self.scope and x['ref']['domain']=='parser' and after<x['ordinal']<=h for x in rows),'embedding_auto_page')
        return rows
    def rows(self):
        after=0
        while True:
            page=self.list_published(after=after,limit=128)
            if not page:return
            for row in page:yield self.get_metadata(row['ref'])
            end=page[-1]['ordinal'];need(end>after,'embedding_auto_cursor');after=end
    def find(self,kind,id,*,domain=None,version=None):
        if domain not in (None,'parser'):return None
        # Find at pinned ordinal, not reader's moving latest head.
        found=None
        for row in self.rows():
            r=row['ref']
            if r['kind']==kind and r['id']==id and (version is None or r['version']==version):found=row
        return found
    def read(self,ref):self.get_metadata(ref);return self.reader.read(ref)

class AutoSemantic(LiveSemantic):
    def __init__(self,s,raw,claim,catalog_plan):
        self.stand=s;self.claim=claim;self.root=s.root/'embedding';self.registry=self.cache=None;self.vec=None;self.parser_task=None
        self.query_task_id=op(claim['claim_id'],'embedding-query');self.doc=read_policy(s)
        self.p={**self.doc,**catalog_plan};self.gate=_gate(s);self.cfg=replace(deployment(self.p),shared_resource_key=resource(self.doc['group_account_id']),data_category='live_raw_teaching')
        self.query=structural_query(s.source,raw);self.cfg.check_input_bound(self.query)
        try:
            self.registry,reader=catalog_for(s);self.catalog=AutoCatalog(reader,self.p)
            self.cache=SQLiteVectors(self.root/'vectors.db',readonly=True);self.search=KnowledgeSearch(self.catalog,vectors=self.cache,profile=self.cfg.profile)
            self.pin=self.search.query_pin(self.query);self.current()
            self.semantic=DeferredParserQuery(self.query,self.pin,self.cache,self.readback,content_digest(self.p))
        except BaseException:self.close();raise
    def current(self):
        need(read_policy(self.stand)==self.doc and time.time_ns()//1000000<self.doc['expires_at_ms'],'embedding_auto_changed')
        with self.gate.session.atomic() as db:p,_,d,_,_=self.gate._current(db)
        need(d==self.doc['chat_policy_digest'] and p['account_id']==self.doc['group_account_id'] and p['secret_version']!=self.p['secret_version'],'embedding_auto_group_changed')
        self.catalog.validate();return True
    def index_missing(self,*,current,until):
        from .runtime_stand import _owned_file
        path=self.root/'.index.lock'
        try:fd=_owned_file(path,create=True)
        except FileExistsError:fd=_owned_file(path)
        try:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return False
            return self._index_missing(current=current,until=until)
        finally:os.close(fd)
    def _index_missing(self,*,current,until):
        s=self.stand;cfg=self.cfg;missing=[];more=False
        for row in self.catalog.rows():
            pin,_=self.search._document(row)
            if self.cache._get(row['ref'],pin) is not None:continue
            tid=op([content_digest(self.doc),row['ref']],'embedding-index')
            with s.session.atomic() as db:
                if db.execute("SELECT 1 FROM f02_history WHERE scope=? AND kind='task' AND id=? LIMIT 1",(s.session.scope_key,tid)).fetchone():continue
            if len(missing)==MAX_INDEX:more=True;break
            missing.append((row,tid))
        for row,tid in missing:
            self.current();need(current() is not False,'embedding_auto_source_changed')
            ttl=min(self.p['lease_seconds'],int((datetime.fromisoformat(until.replace('Z','+00:00'))-datetime.now(timezone.utc)).total_seconds()),(self.p['expires_at_ms']-time.time_ns()//1000000)//1000)
            if ttl<=cfg.timeout_seconds:return False
            with EmbeddingMaterial(self.root/('live-index.'+tid+'.db')) as mat,SQLiteVectors(self.root/'vectors.db') as vectors:
                sch=Scheduler(s.session,{'embedding':1})
                svc=EmbeddingGateway(s.session,sch,self.catalog,mat,cfg,allowed_endpoints=(cfg.endpoint,),platform_admin=True,credential_reader=lambda:_key(self.root/'secrets',self.p['secret_version'],4096),before_intent=SharedPermit(self.gate,self.doc))
                lim=Limits(1,1,cfg.reserve_input_tokens,0,cfg.cost(cfg.reserve_input_tokens))
                route=svc.gateway.install_route(RoutePolicy(op(tid,'route'),'parser',cfg.resource_key,cfg.profile.model,'customer_provider','customer',('live_raw_teaching',),lim,require_redaction=False,customer_authorized=True))
                task=s.session.create_task(tid,owner_domain='parser',kind='semantic_index',operation_id=op(tid,'create'))
                try:
                    task=s.session.transition_task(tid,'READY',expected_revision=task['revision'],operation_id=op(tid,'ready'))
                    admission=sch.start(tid,op(tid,'attempt'),expected_revision=task['revision'],operation_id=op(tid,'admit'),resource_class='embedding',ttl_seconds=ttl)
                    port=svc.bind(admission['admission_id'],route)
                    svc.approve_live_document(port,row['ref'],authorize_live_metadata=True,available_until=admission['expires_at'])
                    pin,text=port._document(row['ref'])
                    vec=port.encode_checked(pin,text,lambda:self.current() and current() is not False)
                    from .knowledge_search import _unit
                    need(self.current() and current() is not False and port._document(row['ref'])[0]==pin,'embedding_auto_document_changed')
                    vectors._put(row['ref'],pin,_unit(vec,cfg.profile.dimensions))
                finally:
                    try:
                        task=s.session.get_task(tid);s.session.transition_task(tid,'CANCELLED',expected_revision=task['revision'],operation_id=op(tid,'close'),reason_code='embedding.operator_case_closed');sch.refresh(tid)
                    except Exception:pass
        return not more
    def dispatch(self,parser_task,*,current,until):
        self.index_missing(current=current,until=until)
        need(any(self.cache._get(row['ref'],self.search._document(row)[0]) is not None for row in self.catalog.rows()),'embedding_auto_index_unavailable')
        return super().dispatch(parser_task,current=current,until=until)


def index_tick(root,stop,completed_through=None):
    """Owner-approved metadata-only poll; no F07 writer or owner stand lock."""
    from pathlib import Path
    from types import SimpleNamespace
    from uuid import uuid4
    from datetime import timedelta
    from .runtime_stand import _private_dir,_read_json,_decode_config,CONFIG as STAND_CONFIG
    from .runtime_ingress_stand import _file_token
    from .state import SQLiteStateStore
    from ._f04 import timestamp
    root=_private_dir(Path(root));path=root/STAND_CONFIG
    cfg=_read_json(path,32768,private=True);scope,source,operator,_,_=_decode_config(cfg)
    identity=_file_token(root/'state.db',writable=True)
    def current():
        return not stop.is_set() and _read_json(path,32768,private=True)==cfg and _file_token(root/'state.db',writable=True)==identity
    if not current():return
    with SQLiteStateStore(root/'state.db',existing=True) as db:
        s=SimpleNamespace(root=root,scope=scope,source=source,operator_id=operator,session=db.session(scope,operator,roles=('owner',)))
        p=plan(s)
        if not p:return None
        if p['through']==completed_through or not p['documents']:return p['through']
        policy=read_policy(s);v=AutoSemantic(s,'',{'claim_id':str(uuid4())},p)
        try:
            until=timestamp(min(datetime.now(timezone.utc)+timedelta(seconds=policy['lease_seconds']),datetime.fromtimestamp(policy['expires_at_ms']/1000,tz=timezone.utc)))
            return p['through'] if v.index_missing(current=current,until=until) else None
        finally:v.close()
