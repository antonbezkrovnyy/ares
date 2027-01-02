"""Explicit domain-specific derived-live HTTPS approval subordinate to the
same live source/account policy. Distinct K05 material grant, no raw export.
No default routing, additional credentials, or independent rate bucket.
"""
from copy import deepcopy
from pathlib import Path
from datetime import datetime,timezone
import time
from .contracts import canonical_json,content_digest,digest_bytes,load_json
from ._f04 import timestamp
from .engine_types import EngineError,EngineWait
from .gateway import ContextAccess,RoutePolicy
from .live_derived_contract import CATEGORY,check_source
from .live_raw_contract import CATEGORY as LIVE_RAW
from .llm_provider import OpenAIProposalProvider,RULE_FORMATS
from .provider_egress_gate import ProviderEgressGate,EgressError,need,is_digest,_deadline_ms,BINDING,resource
from .provider_https_transport import ApprovedHTTPSProvider,_load_approval,_config
from .research_gateway import OpenAIResearchProvider,ResearchBridge
from .research_material import ResearchMaterial
FORMAT='ares.provider.derived-https-approval/1'
FIELDS=set('format scope source operator_id domain parent_policy_digest parent_https_digest expires_at_ms supported_rule_formats'.split())
SCHEMA='''CREATE TABLE IF NOT EXISTS provider_downstream_https_approval(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,domain TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,domain))'''

def _check(gate,a):
    need(type(a) is dict and set(a)==FIELDS and a['format']==FORMAT and all(a[k]==v for k,v in gate.identity.items()) and a['domain'] in ('normalization','taxonomy') and is_digest(a['parent_policy_digest']) and is_digest(a['parent_https_digest']),'derived_https_approval')
    p,settings=_load_approval(gate,a['parent_https_digest'])
    need(p['classification']==LIVE_RAW and a['parent_policy_digest']==content_digest(p) and type(a['expires_at_ms']) is int and gate._now()<a['expires_at_ms']<=min(p['expires_at_ms'],settings['expires_at_ms']),'derived_https_parent')
    f=a['supported_rule_formats'];prefix='ares.'+a['domain']
    need(type(f) is list and bool(f) and len(f)==len(set(f)) and all(x in RULE_FORMATS and (x.startswith(prefix+'/') or x.startswith(prefix+'.')) for x in f),'derived_https_formats')
    selected={**settings,'domain':a['domain'],'expires_at_ms':a['expires_at_ms'],'supported_rule_formats':f}
    _config(p,selected)
    return p,selected

def approve_domain(gate,body,sha256,*,authorize):
    need(type(gate) is ProviderEgressGate and authorize is True and type(body) is bytes and is_digest(sha256) and digest_bytes(body)==sha256,'derived_https_approval');gate.session.require_role('owner');gate.session.authorize('egress.derived.approve')
    try:
        a=load_json(body);_check(gate,a);d=content_digest(a)
        with gate.session.atomic() as db:
            _check(gate,a);db.execute(SCHEMA);old=db.execute('SELECT body,digest,file_sha FROM provider_downstream_https_approval WHERE scope=? AND source=? AND operator_id=? AND domain=?',(*gate.key,a['domain'])).fetchone()
            if old:need(load_json(old[0])==a and old[1]==d and old[2]==sha256,'derived_https_conflict')
            else:db.execute('INSERT INTO provider_downstream_https_approval VALUES(?,?,?,?,?,?,?)',(*gate.key,a['domain'],canonical_json(a).decode(),d,sha256))
        return {'approval_digest':d,'domain':a['domain'],'classification':CATEGORY}
    except EgressError:raise
    except Exception:raise EgressError('egress.derived_https_approval_invalid') from None

def _load_domain(gate,domain,digest):
    with gate.session.atomic() as db:
        row=db.execute('SELECT body,digest,file_sha FROM provider_downstream_https_approval WHERE scope=? AND source=? AND operator_id=? AND domain=?',(*gate.key,domain)).fetchone()
        need(row is not None,'derived_https_missing');a=load_json(row[0]);need(is_digest(digest) and row[1]==digest==content_digest(a) and is_digest(row[2]),'derived_https_integrity');p,settings=_check(gate,a)
        return a,p,settings

class DerivedHTTPSProvider(ApprovedHTTPSProvider):
    category=CATEGORY
    def __init__(self,gate,material,*,approval_digest,secret_directory,domain,authorize_https):
        need(authorize_https is True and type(gate) is ProviderEgressGate and type(material) is ResearchMaterial and material.scope==gate.scope and material.category==self.category,'derived_https_approval')
        a,p,settings=_load_domain(gate,domain,approval_digest)
        need(material.derived_source['domain']==domain and material.derived_source['parent_policy_digest']==a['parent_policy_digest'] and material.derived_source['expires_at_ms']<=a['expires_at_ms'],'derived_https_source')
        self.gate=gate;self.approval_digest=approval_digest;self.secret_directory=Path(secret_directory);self.domain=domain;self._settings=deepcopy(settings);self.policy_digest=a['parent_policy_digest'];self.secret_version=settings['secret_version'];self.account_id=settings['account_id']
        OpenAIProposalProvider.__init__(self,_config(p,settings),material,clock=material.clock)
    def _pinned(self):
        a,p,settings=_load_domain(self.gate,self.domain,self.approval_digest)
        need(settings==self._settings and self.policy_digest==a['parent_policy_digest'] and self.config==_config(p,settings) and self.secret_version==settings['secret_version'] and self.account_id==settings['account_id'] and self.store.derived_source['domain']==self.domain and self.store.derived_source['parent_policy_digest']==self.policy_digest,'derived_https_changed')
        return p
    def _preflight(self,r):
        self._pinned();g=self.store.grant(r.task_ref,r.route_policy_ref,self.domain)
        need(g['category']==self.category and g['derived_source']==self.store.derived_source and _deadline_ms(r.deadline)<=self.store.derived_source['expires_at_ms'],'derived_https_grant')
        env,key,timeout=OpenAIResearchProvider._preflight(self,r);need(env['view']['domain']==self.domain,'derived_https_domain');return env,key,timeout
    def access(self,request):
        try:self._preflight(request);return ContextAccess(True,(self.category,),False)
        except Exception:return ContextAccess(False,(self.category,),False)

class DerivedHTTPSHost:
    """Trusted task composition. Caller must revalidate exact independent evidence
    and upstream K01 authority in current(), and permit only approved projections.
    """
    category=CATEGORY
    provider_class=DerivedHTTPSProvider
    def __init__(self,stand,*,domain,approval_digest,secret_directory,source,current,plan_sha256,suite_sha256,authorize,context_guard=None):
        need(authorize is True and callable(current) and (context_guard is None or callable(context_guard)) and is_digest(plan_sha256) and is_digest(suite_sha256),'derived_host_approval')
        self.stand=stand;self.source=check_source(source);self.current=current;self.domain=domain
        need(self.source['domain']==domain and all(self.source[k]==getattr(stand,k) for k in ('scope','source','operator_id')),'derived_host_scope')
        self.plan_sha256=plan_sha256;self.suite_sha256=suite_sha256;self.context_guard=context_guard;self.task=None;self.route=None
        self.gate=ProviderEgressGate(stand.session,source=stand.source,operator_id=stand.operator_id,origin_reader=self._origin,grant_reader=self._grant,context_reader=self._context)
        self.material=ResearchMaterial(':memory:',stand.scope,derived_source=self.source)
        try:self.provider=self.provider_class(self.gate,self.material,approval_digest=approval_digest,secret_directory=secret_directory,domain=domain,authorize_https=True)
        except BaseException:self.material.close();raise
    def __enter__(self):return self
    def __exit__(self,*_):
        if self.task is not None:self.material.revoke_task(self.task['id'])
        self.material.close()
    def route_policy(self,route_id,limits):
        c=self.provider.config
        return RoutePolicy(route_id,self.domain,resource(self.provider.account_id),c.model,c.route_kind,c.payer,(self.category,),limits,require_redaction=False,customer_authorized=True)
    def bind(self,task_ref,route_ref,*,available_until):
        need(self.task is None and self.current() is True,'derived_host_binding');self.task=deepcopy(task_ref);self.route=deepcopy(route_ref)
        self.material.authorize_derived_task(self.task,self.route,self.domain,derived_source=self.source,authorize=True,available_until=available_until)
        b={'format':BINDING,**self.gate.identity,'policy_digest':self.provider.policy_digest,'case_id':self.source['case_id'],'task_ref':self.task,'route_ref':self.route,'domain':self.domain,'classification':self.category,'origin_manifest_digest':self.source['material_digest'],'plan_sha256':self.plan_sha256,'suite_sha256':self.suite_sha256,'expires_at_ms':_deadline_ms(available_until),'derived_source':self.source}
        return self.gate.bind(b,authorize=True)
    def _origin(self,b):
        need(self.current() is True and b['task_ref']==self.task and b['route_ref']==self.route and b['derived_source']==self.source and b['plan_sha256']==self.plan_sha256 and b['suite_sha256']==self.suite_sha256,'derived_host_origin')
        return {k:b[k] for k in ('scope','source','operator_id','case_id','classification','origin_manifest_digest','plan_sha256','suite_sha256','derived_source')}
    def _grant(self,b):return self.material.grant(b['task_ref'],b['route_ref'],self.domain)
    def _context(self,r,b):
        self._origin(b);env=self.material.context(r);need(env['view']['domain']==self.domain and (self.context_guard is None or self.context_guard(env) is True),'derived_host_context')
        return {'task_ref':r.task_ref,'route_ref':r.route_policy_ref,'context_ref_digest':content_digest(r.context_ref),'category':self.category}

class DerivedBridge(ResearchBridge):
    def _prepare(self,ctx):
        r,aid=super()._prepare(ctx)
        until=self.store.grant(r.task_ref,r.route_policy_ref,self.owner)['available_until']
        if r.deadline>until:raise EngineWait('input.expired')
        while True:
            try:allowed=self.provider.before_intent(r)
            except EgressError:raise EngineError('policy.denied') from None
            if allowed['allowed']:return r,aid
            delay=allowed['retry_after_ms'];time.sleep(min(1.0,delay/1000) if delay is not None else .25)
