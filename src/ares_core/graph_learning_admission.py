"""Explicit owner-approved manual admission for this separate graph study.

No credentials are read and no provider dispatch occurs in prepare/approve.
The caller supplies the established StudyRoute and exact preregistration digest;
this module never invents a route, payer, price, key, token cap or call budget.
"""
from __future__ import annotations
from dataclasses import dataclass,replace
from copy import deepcopy
from .contracts import content_digest
from .domains import demo_scope
from .domains.parser_graph import COMPONENT_FORMAT,GRAPH_FORMAT
from .study_route import StudyRoute
from .research_gateway import ResearchProviderConfig
from .experiment_admission import OWNER_EVIDENCE
from . import graph_learning_fixture as f

FORMAT="ares.synthetic.graph_learning.manual_admission/1"


def need(ok,reason="learning.graph.manual_authorization"):
    if not ok:raise ValueError(reason)


def _checked(route):
    need(type(route)is StudyRoute,"learning.graph.manual_route")
    # Revalidate copied mutable cost documents and exact allowed endpoint.
    route=replace(route,max_cost=deepcopy(route.max_cost),max_call_cost=deepcopy(route.max_call_cost))
    cfg,a=route.config,route.admission
    need(type(cfg)is ResearchProviderConfig and route.synthetic_authorized is True
         and a.acceptance_policy==OWNER_EVIDENCE and a.task_model_calls is not None and a.task_tool_calls is not None,
         "learning.graph.manual_explicit_budget")
    need({COMPONENT_FORMAT,GRAPH_FORMAT}<=set(cfg.supported_rule_formats),"learning.graph.manual_format")
    need(route.owner_public_key is not None and route.owner_fingerprint is not None,"learning.graph.manual_trace_recipient")
    # A provider-wide plan cannot silently restart its window for each profile.
    # Local HTTP test doubles do not need external shared account admission.
    need(cfg.route_kind=="customer_local" or route.run_rate_gate is not None,"learning.graph.manual_shared_rate")
    return route


def prepare_manual_manifest(route):
    route=_checked(route);cfg,a=route.config,route.admission
    manifest=f.preregister(demo_scope())
    experiment=a.report()
    experiment["representation"].pop("sequential_case_domains",None)
    experiment["representation"]["profile_tasks"]=f.MAX_TASKS
    manifest["manual_admission"]={"format":FORMAT,"profile":f.PROFILE,
        "route":{"endpoint_digest":content_digest(cfg.endpoint),"model_digest":content_digest(cfg.model),
                 "route_kind":cfg.route_kind,"payer":cfg.payer,"currency":cfg.currency,
                 "input_rate":cfg.input_rate,"output_rate":cfg.output_rate,"credential_binding":content_digest(cfg.api_key_env),
                 "credential_supplier":route.credential is not None,
                 "supported_rule_formats":list(cfg.supported_rule_formats)},
        "experiment":experiment,"budget":{"max_cost":route.max_cost,"max_call_cost":route.max_call_cost,
            "max_input_total":route.max_input_total,"max_output_total":route.max_output_total},
        "recipient_sha256":route.owner_fingerprint,"synthetic_authorized":True,
        "customer_authorized":route.customer_authorized,"included_plan_authorized":route.included_plan_authorized,
        "shared_rate_gate":route.run_rate_gate is not None}
    # The local mock caps are not silently used for an independently approved
    # provider experiment. The exact monetary/token/time/decision limits here
    # come from the owner's explicit admitted route.
    manifest["admission"]={"task_calls":a.task_ceiling(),"task_tools":a.task_tool_ceiling(),
        "tasks":f.MAX_TASKS,"global_calls":a.calls,"max_input_per_call":a.input_tokens,
        "max_output_per_call":a.output_tokens,"case_timeout_seconds":a.case_timeout_seconds,
        "finish_corrections":a.finish_corrections}
    return manifest


@dataclass(frozen=True)
class GraphManualAdmission:
    route: StudyRoute
    approved_manifest_digest: str
    external_synthetic_approved: bool

    def __post_init__(self):
        need(self.external_synthetic_approved is True)
        route=_checked(self.route);object.__setattr__(self,"route",route)
        need(content_digest(prepare_manual_manifest(route))==self.approved_manifest_digest,
             "learning.graph.manual_manifest_mismatch")

    def manifest(self):
        value=prepare_manual_manifest(self.route)
        need(content_digest(value)==self.approved_manifest_digest,"learning.graph.manual_manifest_mismatch")
        return value
