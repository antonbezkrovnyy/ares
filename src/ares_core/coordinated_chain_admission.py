"""Explicit owner admission for one preregistered K20 coordinated live chain.

This is an admission/fixture contract, not a network entry point. It does not
read credentials, allocate provider quota, admit F02 tasks, publish, or run the
model. The eventual trusted host must bind the exact consent to *every* F04
route and owner task, and stop on unresolved effects. The existing script
profile and StudyTrace/1 remain distinct.
"""
from __future__ import annotations
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
from decimal import Decimal, localcontext
from math import ceil, isfinite
from typing import Callable
from urllib.parse import urlsplit

from .contracts import content_digest, validate_contract
from .control_capacity import MAX_TASK_MODEL_CALLS, MAX_TASK_TOOL_CALLS
from .coordinated_research import DOMAINS, StageLimits
from .domains import demo_scope
from .domains.parser_graph import GRAPH_FORMAT
from .engine_types import Limits as EngineLimits
from .experiment_admission import (ADMISSION_TTL_LIMIT, CONTEXT_RESULT_LIMIT,
    OWNER_EVIDENCE, ProviderPlan, TASK_CORRECTION_LIMIT)
from .gateway import Limits
from .llm_provider import TAXONOMY_CLASS_FORMAT, TAXONOMY_MODULE_FORMAT, TAXONOMY_MULTI_FORMAT
from .normalization_chain import CHAIN_PROFILE_FORMAT
from .normalization_knowledge import LOOKUP, SEMANTIC, TRANSFORM
from .research_gateway import ResearchProviderConfig
from .study_route import SharedRateGate, _validate_route
from . import diverse_chain_fixture as fixture
from . import learning_fixture as base

PROFILE="k20.synthetic.coordinated-plain-kv-chain.v1"
FORMAT="ares.synthetic.coordinated-chain.admission/1"
MANIFEST_FORMAT="ares.synthetic.coordinated-chain.owner-manifest/1"

class ChainAdmissionError(ValueError): pass

def need(ok, code="invalid"):
    if not ok: raise ChainAdmissionError("coordinated.chain."+code)

def count(v, lo, hi):return type(v) is int and lo<=v<=hi

def digest(v):return type(v) is str and len(v)==64 and all(c in "0123456789abcdef" for c in v)

@dataclass(frozen=True)
class Role:
    role: str
    domain: str
    task_kind: str
    target_id: str
    provider_format: str
    stage: bool=False
    target_version: str=base.VERSION

# This roster is the existing K20 gamma case, not a model-chosen arbitrary
# workflow. These are distinct independently owned tasks; a source-binding
# contract is a separate non-model owner action and is NOT an additional task.
_source=fixture.PlainKV()
ROLE_SPECS=(
    Role("parser", "parser", "research_parser_graph", _source.rule_id("parser"), GRAPH_FORMAT, True),
    *(Role("semantic."+s,"normalization","research_normalization_asset","diverse.semantic."+s,SEMANTIC)
      for s in base.SEMANTICS),
    *(r for name,_ in fixture.LOOKUP_PAIRS for r in (
        Role("lookup."+name,"normalization","research_normalization_asset","diverse.lookup."+name,LOOKUP),
        Role("transform."+name,"normalization","research_normalization_asset","diverse.transform."+name,TRANSFORM))),
    *(Role("transform."+op,"normalization","research_normalization_asset","diverse.transform."+op,TRANSFORM)
      for op in dict.fromkeys(o for o in base.OPERATIONS if o!="enum")),
    Role("chain-profile","normalization","research_normalization_asset",_source.rule_id("normalization"),CHAIN_PROFILE_FORMAT),
    # Profile materialization has no model authoring proposal; the K05 wire
    # uses the base normalization decision schema for its registered tools.
    Role("normalization","normalization","research_normalization_profile",_source.rule_id("normalization"),"ares.normalization/1.0.0",True),
    Role("module","taxonomy","research_module_definition",base.MODULE_ID,TAXONOMY_MODULE_FORMAT),
    Role("class","taxonomy","research_class_definition",base.CLASS_ID,TAXONOMY_CLASS_FORMAT),
    Role("taxonomy","taxonomy","research_rule",_source.rule_id("taxonomy"),TAXONOMY_MULTI_FORMAT,True),
)
ROLE_BY_NAME={r.role:r for r in ROLE_SPECS}
ROLE_ORDER=tuple(ROLE_BY_NAME)
REQUIRED_FORMATS=frozenset(r.provider_format for r in ROLE_SPECS)
# Derived from the exact roster and F03 capacity, NOT the old 3-domain trace
# limit or an estimate of model quality. Each task gets its own bounded shard.
MAX_CHAIN_CALLS=len(ROLE_SPECS)*MAX_TASK_MODEL_CALLS

@dataclass(frozen=True)
class RoleBudget:
    role: str
    model_calls: int
    tool_calls: int
    max_input_tokens: int
    max_output_tokens: int
    max_cost: dict

    def __post_init__(self):
        need(type(self.role) is str and self.role in ROLE_BY_NAME and
             count(self.model_calls,1,MAX_TASK_MODEL_CALLS) and count(self.tool_calls,0,MAX_TASK_TOOL_CALLS) and
             count(self.max_input_tokens,1,(1<<53)-1) and count(self.max_output_tokens,1,(1<<53)-1),"role_budget")
        object.__setattr__(self,"max_cost",deepcopy(validate_contract("Money",self.max_cost)))

    def limits(self):
        return Limits(1,self.model_calls,self.max_input_tokens,self.max_output_tokens,deepcopy(self.max_cost))

@dataclass(frozen=True)
class ChainExperiment:
    plan: ProviderPlan
    calls: int
    input_tokens: int
    output_tokens: int
    case_timeout_seconds: int
    io_timeout_seconds: float
    finish_corrections: int
    roles: tuple[RoleBudget,...]
    acceptance_policy: str=OWNER_EVIDENCE

    def __post_init__(self):
        need(type(self.plan) is ProviderPlan and self.acceptance_policy==OWNER_EVIDENCE and
             count(self.calls,1,MAX_CHAIN_CALLS) and count(self.finish_corrections,0,TASK_CORRECTION_LIMIT) and
             count(self.case_timeout_seconds,1,ADMISSION_TTL_LIMIT-300) and
             type(self.io_timeout_seconds) in (int,float) and isfinite(self.io_timeout_seconds) and
             0<self.io_timeout_seconds<=self.case_timeout_seconds,"experiment")
        self.plan.enforce(self.input_tokens,self.output_tokens)
        need(type(self.roles) is tuple and all(type(x) is RoleBudget for x in self.roles) and
             tuple(x.role for x in self.roles)==ROLE_ORDER and self.calls<=sum(x.model_calls for x in self.roles),"roles")
        roles=tuple(replace(x,max_cost=deepcopy(x.max_cost)) for x in self.roles)
        for r in roles:
            need(r.model_calls<=self.calls and self.input_tokens<=r.max_input_tokens<=r.model_calls*self.input_tokens and
                 self.output_tokens<=r.max_output_tokens<=r.model_calls*self.output_tokens,"role_budget")
        object.__setattr__(self,"roles",roles)

    def role(self,name):
        need(type(name) is str and name in ROLE_BY_NAME,"role")
        r=self.roles[ROLE_ORDER.index(name)]
        return replace(r,max_cost=deepcopy(r.max_cost))

    def report(self):
        return {"provider_plan":asdict(self.plan),"max_calls":self.calls,"input_tokens_per_call":self.input_tokens,
                "output_tokens_per_call":self.output_tokens,"case_timeout_seconds":self.case_timeout_seconds,
                "io_timeout_ms":ceil(self.io_timeout_seconds*1000),"finish_corrections":self.finish_corrections,
                "acceptance_policy":self.acceptance_policy,"roles":[asdict(r) for r in self.roles],
                "representation":{"tasks":len(ROLE_SPECS),"model_decisions_per_task":MAX_TASK_MODEL_CALLS,
                "tool_invocations_per_task":MAX_TASK_TOOL_CALLS,"max_sharded_calls":MAX_CHAIN_CALLS},
                "sequential_case_concurrency":1}


def _chain_representation(a):
    # Separate type/roster and sharded representation, never a bypass of the
    # existing StudyRoute/1 constructor or a 3-domain archive.
    need(type(a) is ChainExperiment and len(a.roles)==len(ROLE_SPECS) and
         a.calls<=MAX_CHAIN_CALLS,"representation")

@dataclass(frozen=True)
class CoordinatedChainRoute:
    config: ResearchProviderConfig
    admission: ChainExperiment
    allowed_endpoint: str
    max_cost: dict
    max_call_cost: dict
    max_input_total: int
    max_output_total: int
    synthetic_authorized: bool
    customer_authorized: bool
    included_plan_authorized: bool
    owner_public_key: bytes
    owner_fingerprint: str
    credential: Callable[[],str] | None=field(repr=False,compare=False)
    run_rate_gate: SharedRateGate | None=field(repr=False,compare=False)

    def __post_init__(self):
        need(type(self.config) is ResearchProviderConfig and type(self.owner_public_key) is bytes and
             digest(self.owner_fingerprint),"trace_recipient")
        _validate_route(self,ChainExperiment,_chain_representation)
        # Revalidate any mutable documents after a trusted caller has held the
        # dataclass; only the exact closed route/role plan may be admitted.
        a=replace(self.admission,roles=tuple(replace(x,max_cost=deepcopy(x.max_cost)) for x in self.admission.roles))
        object.__setattr__(self,"admission",a)
        c=self.config;u=urlsplit(c.endpoint);loopback=u.hostname in {"127.0.0.1","::1"}
        if c.route_kind=="customer_local":
            need(loopback and u.scheme=="http" and c.allow_loopback_http is True,"loopback_route")
        else:
            need(not loopback and u.scheme=="https" and c.allow_loopback_http is False and
                 self.run_rate_gate is not None,"external_route_requires_shared_rate")
        need(REQUIRED_FORMATS<=set(c.supported_rule_formats),"rule_formats")
        need(a.input_tokens<=self.max_input_total<=a.calls*a.input_tokens and
             a.output_tokens<=self.max_output_total<=a.calls*a.output_tokens,"shared_tokens")
        for r in a.roles:
            need(r.max_input_tokens<=self.max_input_total and r.max_output_tokens<=self.max_output_total and
                 r.max_cost["currency"]==c.currency and
                 Decimal(c.cost(a.input_tokens,a.output_tokens)["amount"])<=Decimal(r.max_cost["amount"])<=Decimal(self.max_cost["amount"]),"role_budget")
        # K18's three route allocations are individually independent capacities.
        # Auxiliary role capacities share the SAME F04 provider/tenant/payer
        # budget; they need not reserve their maximum upfront. No allocation can
        # make the sum of the three K18 stage route ceilings exceed the case cap.
        stage=[a.role(n) for n in DOMAINS]
        with localcontext() as ctx:
            ctx.prec=100
            need(sum(x.model_calls for x in stage)<=a.calls and
                 sum(x.max_input_tokens for x in stage)<=self.max_input_total and
                 sum(x.max_output_tokens for x in stage)<=self.max_output_total and
                 sum((Decimal(x.max_cost["amount"]) for x in stage),Decimal(0))<=Decimal(self.max_cost["amount"]),"stage_budget")

    @property
    def transport(self):return "http-loopback-test" if self.config.route_kind=="customer_local" else "authorized-http-research"

    def limits(self):return Limits(1,self.admission.calls,self.max_input_total,self.max_output_total,deepcopy(self.max_cost))
    def role_limits(self,name):return self.admission.role(name).limits()
    def stage_limits(self):
        a=self.admission
        return {n:StageLimits(a.role(n).model_calls,a.role(n).tool_calls,a.input_tokens,a.output_tokens,
                             min(a.role(n).tool_calls,CONTEXT_RESULT_LIMIT),a.finish_corrections) for n in DOMAINS}
    def engine_limits(self,name):
        a=self.admission;r=a.role(name)
        return EngineLimits(max_model_calls=r.model_calls,max_tool_calls=r.tool_calls,
                            context_results=min(r.tool_calls,CONTEXT_RESULT_LIMIT),context_evidence=64,
                            max_corrections=a.finish_corrections)


def _recheck(route):
    need(type(route) is CoordinatedChainRoute,"route_type")
    return replace(route,max_cost=deepcopy(route.max_cost),max_call_cost=deepcopy(route.max_call_cost))


def _route_manifest(route):
    c=route.config
    return {"endpoint_digest":content_digest(c.endpoint),"model_digest":content_digest(c.model),
            "credential_binding_digest":content_digest(c.api_key_env),"credential_supplier":route.credential is not None,
            "route_kind":c.route_kind,"payer":c.payer,"currency":c.currency,"input_rate":c.input_rate,
            "output_rate":c.output_rate,"supported_rule_formats":list(c.supported_rule_formats),
            "max_cost":deepcopy(route.max_cost),"max_call_cost":deepcopy(route.max_call_cost),
            "max_input_total":route.max_input_total,"max_output_total":route.max_output_total,
            "recipient_sha256":route.owner_fingerprint,"shared_rate_gate":route.run_rate_gate is not None,
            "synthetic_authorized":route.synthetic_authorized,"customer_authorized":route.customer_authorized,
            "included_plan_authorized":route.included_plan_authorized,"transport":route.transport}


def prepare_owner_manifest(route,runtime_sha256,source_tree_digest):
    """Preflight only. Owner-private: contains independent controls/labels.

    Source tree digest is an explicit immutable release/source digest supplied
    by the trusted runner, NOT a learned decision; verify the checkout before
    execution. Neither this manifest nor the fixture's heldouts may enter K05.
    """
    route=_recheck(route);need(digest(runtime_sha256) and digest(source_tree_digest),"source_identity")
    corpus=fixture.preregister(demo_scope())
    return {"format":MANIFEST_FORMAT,"profile":PROFILE,"runtime_sha256":runtime_sha256,
            "source_tree_digest":source_tree_digest,"owner_corpus":corpus,
            "owner_corpus_digest":content_digest(corpus),
            "admission":{"format":FORMAT,"route":_route_manifest(route),"experiment":route.admission.report(),
                         "roles":[asdict(r) for r in ROLE_SPECS],"no_automatic_retry":True,
                         "separate_owner_release_and_activation":True,"trace_required":True,
                         "bootstrap_native_not_learned":True,"scripted_peer_allowed":False}}

@dataclass(frozen=True)
class ChainManualAdmission:
    route: CoordinatedChainRoute
    runtime_sha256: str
    source_tree_digest: str
    approved_manifest_digest: str
    synthetic_activation_authorized: bool
    external_synthetic_authorized: bool

    def __post_init__(self):
        need(self.synthetic_activation_authorized is True and type(self.external_synthetic_authorized) is bool,"activation_authorization")
        route=_recheck(self.route);object.__setattr__(self,"route",route)
        need(self.external_synthetic_authorized is (route.transport=="authorized-http-research"),"egress_authorization")
        self.manifest()

    def manifest(self):
        value=prepare_owner_manifest(self.route,self.runtime_sha256,self.source_tree_digest)
        need(digest(self.approved_manifest_digest) and content_digest(value)==self.approved_manifest_digest,"manifest_mismatch")
        return value

    def public_identity(self):
        # Only stable metadata/digests, never owner corpus, teaching, holdouts,
        # arbitrary route strings, or credentials. Not a sign-off to dispatch.
        m=self.manifest()
        return {"format":FORMAT,"profile":PROFILE,"manifest_digest":self.approved_manifest_digest,
                "owner_corpus_digest":m["owner_corpus_digest"],"runtime_sha256":self.runtime_sha256,
                "source_tree_digest":self.source_tree_digest,"transport":self.route.transport,
                "route_digest":content_digest(m["admission"]["route"]),
                "recipient_sha256":self.route.owner_fingerprint,"planned_roles":list(ROLE_ORDER),
                "calls_cap":self.route.admission.calls,"external_synthetic_authorized":self.external_synthetic_authorized}


def verify_domain_role(name,domain,task):
    """Trusted bind-time identity predicate, not a replacement for _bound or ACL.

    The actual task must still have exact inputs, goal, upstream pins, owner
    controls, scope, route grant and separate owner authorization verified.
    """
    role=ROLE_BY_NAME.get(name)
    need(role is not None and task["scope"]==domain.scope==demo_scope() and
         task["owner_domain"]==role.domain==domain.descriptor.domain_id and
         task["kind"]==role.task_kind and tuple(domain.descriptor.task_types)==(role.task_kind,) and
         getattr(domain,"rule_id",None)==role.target_id and getattr(domain,"version",None)==role.target_version and
         getattr(domain,"rule_format",role.provider_format)==role.provider_format and domain._bound(task) is True,"role_binding")
    return role
