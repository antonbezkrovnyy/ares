"""Closed PG owner web snapshot, revalidated even on the credential-less reader.

Digest is integrity, not a MAC. Do not reflect extra fields in an otherwise
valid local file; all returned values are technical identity/closed metadata.
"""
from .stand_dashboard_data import _identifier,_digest,_integer,_timestamp
from .stand_owner_results import need,TOOL_NAMES,TOOL_STATES,FEEDBACK_CATEGORIES
from .stand_observability import _CALL,_REASON,_OUTCOMES
from .stand_live_inspect import JOB_STATES,PUB_STATES
from .transport_provenance import checked_provenance
from .contracts_schema import TASK_STATES
from .domains.rules import token,version
DOMAINS=("parser","normalization","taxonomy")
CODECS=("json-object","ordered-kv","literal-template","component-graph","other")
TASK_KINDS=("research_parser","research_rule","research_normalization_profile","research_module_definition","research_parser_component","research_parser_graph","research_normalization_asset","research_class_definition","other")
QUEUE_REASONS=("claim_requires_review","expired","policy_revoked","manifest_expired","other")
TRACE_ACTIONS=("tool","propose","finish","defer","invalid","stop","report_feedback","propose_requirement","other")
def shape(x,*keys):need(type(x) is dict and set(x)==set(keys))
def enum(x,values,optional=False):need((optional and x is None) or (type(x) is str and x in values))
def nullable(x,fn):need(x is None or fn(x) is not None)
def n(x):need(_integer(x) is not None)
def ident(x):nullable(x,_identifier)
def dg(x):nullable(x,_digest)
def boolean(x):need(type(x) is bool)
def time(x):nullable(x,_timestamp)
def page(p,fn,extras=(),max_rows=25):
    shape(p,"available","rows","limit","more",*extras);need(p["available"] is True)
    n(p["limit"]);boolean(p["more"]);need(type(p["rows"]) is list and p["limit"]<=max_rows and len(p["rows"])<=p["limit"])
    for row in p["rows"]:fn(row)
def unavailable(p,reasons):shape(p,"available","reason");need(p["available"] is False);enum(p["reason"],reasons)
def counts(value,keys):shape(value,*keys)
def closed_tool(t):
    keys=("tool","status","reason")
    if type(t) is dict and "feedback" in t:
        shape(t,*keys,"feedback");f=t["feedback"];shape(f,"category","blocking");enum(f["category"],FEEDBACK_CATEGORIES);boolean(f["blocking"])
    else:shape(t,*keys)
    enum(t["tool"],(*TOOL_NAMES,"other"));enum(t["status"],(*TOOL_STATES,"other"));enum(t["reason"],(*_REASON,"other"),True)
def candidate(c):
    shape(c,"state","task_id","native_digest","rule","witness_verified","trace","tool_trace")
    enum(c["state"],("staged",));ident(c["task_id"]);dg(c["native_digest"]);need(c["witness_verified"] is True)
    rule=c["rule"];shape(rule,"id","version","codec");need(token(rule["id"]) and version(rule["version"]));enum(rule["codec"],CODECS)
    trace=c["trace"];shape(trace,"possible_handoffs","settled_calls","model_calls_recorded","tool_calls_recorded")
    for x in trace.values():nullable(x,_integer)
    need(type(c["tool_trace"]) is list and len(c["tool_trace"])<=50)
    for tool in c["tool_trace"]:closed_tool(tool)
def job(j):
    shape(j,"observation_id","attempt","sequence","state","reason","task_id","expires_at_epoch","candidate","publication","recheck")
    ident(j["observation_id"]);ident(j["task_id"]);n(j["attempt"]);n(j["sequence"]);n(j["expires_at_epoch"])
    enum(j["state"],(*JOB_STATES,"reused_lexical","other"));enum(j["reason"],QUEUE_REASONS,True)
    if j["candidate"] is not None:candidate(j["candidate"])
    if j["publication"] is not None:
        p=j["publication"];shape(p,"state","capture_semantics_verified","independent_controls_passed");enum(p["state"],PUB_STATES)
        need(p["capture_semantics_verified"] is False and p["independent_controls_passed"] is False)
    if j["recheck"] is not None:
        r=j["recheck"];shape(r,"state","reason","overlay_id","rule","provider_handoffs","capture_semantics_verified")
        enum(r["state"],("reused_lexical","blocked","expired"));enum(r["reason"],("native_current_provisional_match","native_recheck_ambiguous_or_unproven","recheck_deadline","occurrence.material_unavailable","occurrence.material_changed","occurrence.claim_stale","occurrence.inactive","other"))
        dg(r["overlay_id"]);need(type(r["provider_handoffs"]) is int and r["provider_handoffs"]==0 and r["capture_semantics_verified"] is False)
        if r["rule"] is not None:
            rule=r["rule"];shape(rule,"id","version","digest");need(token(rule["id"]) and version(rule["version"]));dg(rule["digest"])
def overlay_rule(r):
    shape(r,"id","version","digest","codec","authority")
    need(token(r["id"]) and version(r["version"]));dg(r["digest"]);enum(r["codec"],CODECS);enum(r["authority"],("provisional_lexical","parser_preview_only"))
def call(r):
    shape(r,"call_id","task_id","created_at","state","reason","route_kind","settled_input_tokens","settled_output_tokens","possible_handoff_receipt","transport_observation")
    ident(r["call_id"]);ident(r["task_id"]);time(r["created_at"]);enum(r["state"],(*_CALL,"other"));enum(r["reason"],(*_REASON,"other"),True)
    enum(r["route_kind"],("community_hosted","customer_provider","customer_local","other"))
    nullable(r["settled_input_tokens"],_integer);nullable(r["settled_output_tokens"],_integer)
    need(r["possible_handoff_receipt"] is None or type(r["possible_handoff_receipt"]) is bool)
    need(r["transport_observation"] is None or checked_provenance(r["transport_observation"]) is not None)
def task(r):
    shape(r,"task_id","revision","owner_domain","kind","state","reason","updated_at")
    ident(r["task_id"]);nullable(r["revision"],_integer);enum(r["owner_domain"],(*DOMAINS,"other"));enum(r["kind"],TASK_KINDS)
    enum(r["state"],(*TASK_STATES,"other"));enum(r["reason"],(*_REASON,"other"),True);time(r["updated_at"])
def feedback(r):
    shape(r,"feedback_id","observation_id","attempt","outcome","owner_domain","task_id","state")
    for k in ("feedback_id","observation_id","task_id"):ident(r[k])
    nullable(r["attempt"],_integer);enum(r["outcome"],(*_OUTCOMES,"other"))
    enum(r["owner_domain"],(*DOMAINS,"other"),True);enum(r["state"],("resolved","awaiting_plan","open"))
def trace(r):
    shape(r,"task_id","sequence","kind","action","tool","state","status","reason","feedback","blocking")
    ident(r["task_id"]);n(r["sequence"]);enum(r["kind"],("task","call","decision","tool","other"))
    enum(r["action"],TRACE_ACTIONS,True);enum(r["tool"],(*TOOL_NAMES,"other"),True);enum(r["state"],(*TASK_STATES,*_CALL,"other"),True)
    enum(r["status"],(*TOOL_STATES,"other"),True);enum(r["reason"],(*_REASON,"other"),True);enum(r["feedback"],(*FEEDBACK_CATEGORIES,"other"),True)
    need(r["blocking"] is None or type(r["blocking"]) is bool)
def knowledge_rule(r,domain):
    shape(r,"domain","kind","id","version","digest","native_digest","published_ordinal","gate_passed","gate_checks","dependency_count")
    need(r["domain"]==domain and r["kind"]=="rule" and token(r["id"]) and version(r["version"]) and r["gate_passed"] is True)
    dg(r["digest"]);dg(r["native_digest"]);n(r["published_ordinal"]);n(r["gate_checks"]);n(r["dependency_count"])
def draft(r,owner):
    shape(r,"case_id","task_id","state","reason","candidate_digest","native_parity","draft_applicable","native_preview_executed","matches_owner_catalog","class_module_semantics_approved","observed_outcome",
          "release","validation_passed","blind_passed","replay_completed","semantic_ground_truth_verified","publication_authority","activation_authority","tool_trace")
    ident(r["case_id"]);ident(r["task_id"]);enum(r["state"],("requested","started","drafted","insufficient","needs_reconcile","proposed_unverified") if owner=="taxonomy" else ("requested","started","drafted","insufficient","needs_reconcile"))
    enum(r["reason"],("insufficient_evidence","native_parity_failed","task_unconfirmed","draft_not_applicable","owner_research_unconfirmed","upstream_interface_incomplete","other"),True)
    dg(r["candidate_digest"]);need(r["native_parity"] is None or type(r["native_parity"]) is bool)
    need(r["draft_applicable"] is None or type(r["draft_applicable"]) is bool);enum(r["observed_outcome"],("classified","taxonomy_error","other") if owner=="taxonomy" else ("normalized","normalization_error","other"),True)
    for k in ("native_preview_executed","matches_owner_catalog","class_module_semantics_approved"):need(r[k] is None or type(r[k]) is bool)
    need(r["class_module_semantics_approved"] is not True)
    if owner=="normalization":need(r["matches_owner_catalog"] is None and r["class_module_semantics_approved"] is None)
    need(r["release"] is None and r["tool_trace"]==[] and all(r[k] is False for k in ("validation_passed","blind_passed","replay_completed","semantic_ground_truth_verified","publication_authority","activation_authority")))
def validate(p):
    shape(p,"available","backend","queue","overlay","calls","tasks","feedback","trace_events","review","semantic","knowledge")
    need(p["available"] is True and p["backend"]=="postgres_control")
    q=p["queue"];shape(q,"available","configured","job_states","candidate_states","publication_states","recent","policy_revoked","queue_policy_recorded_not_expired","cursor","rechecks")
    need(q["available"] is True and q["configured"] is True);boolean(q["policy_revoked"]);boolean(q["queue_policy_recorded_not_expired"]);n(q["cursor"])
    for value,keys in ((q["job_states"],(*JOB_STATES,"reused_lexical")),(q["candidate_states"],("staged",)),(q["publication_states"],PUB_STATES)):
        counts(value,keys)
        for x in value.values():n(x)
    rechecks=q["rechecks"]
    if rechecks.get("available") is True:
        shape(rechecks,"available","states");counts(rechecks["states"],("reused_lexical","blocked","expired"))
        for x in rechecks["states"].values():n(x)
    else:unavailable(rechecks,("not_provisioned",))
    need(type(q["recent"]) is list and len(q["recent"])<=25)
    for j in q["recent"]:job(j)
    o=p["overlay"]
    if o.get("available") is True:
        page(o,overlay_rule,("overlay_id","generation","runtime_export_receipt","includes_provisional","total","authority"))
        dg(o["overlay_id"]);n(o["generation"]);enum(o["runtime_export_receipt"],("pending","exported"));boolean(o["includes_provisional"]);n(o["total"])
        enum(o["authority"],("parser_preview_only_not_full_runtime",))
    else:unavailable(o,("no_active_overlay",))
    page(p["calls"],call);page(p["tasks"],task);page(p["feedback"],feedback)
    if p["trace_events"].get("available") is True:page(p["trace_events"],trace,max_rows=100)
    else:unavailable(p["trace_events"],("not_provisioned",))
    r=p["review"];shape(r,"available","observed","distinct_samples","review_requests","authority","started","reviewed","needs_reconcile","agreed","disagreed","insufficient")
    boolean(r["available"])
    for k in ("observed","distinct_samples","review_requests","started","reviewed","needs_reconcile","agreed","disagreed","insufficient"):nullable(r[k],_integer)
    enum(r["authority"],("observation_and_review_request_only_not_independent_controls",))
    semantic=p["semantic"]
    if semantic.get("available") is True:
        shape(semantic,"available","authority","groups");enum(semantic["authority"],("derived_draft_only_not_semantic_release",))
        shape(semantic["groups"],"normalization","taxonomy","chain")
        for owner in ("normalization","taxonomy"):
            g=semantic["groups"][owner]
            if g.get("available") is True:page(g,lambda row:draft(row,owner))
            else:unavailable(g,("not_provisioned",))
        unavailable(semantic["groups"]["chain"],("not_provisioned",))
    else:unavailable(semantic,("postgres_semantic_release_lane_not_yet_provisioned",))
    k=p["knowledge"];shape(k,"available","backend","authority","groups")
    need(k["available"] is True and k["backend"]=="postgres" and k["authority"]=="current_published_k01_heads_not_runtime_activation")
    shape(k["groups"],*DOMAINS)
    for domain,g in k["groups"].items():
        page(g,lambda row:knowledge_rule(row,domain),("total","unpublished_candidates"));n(g["total"]);n(g["unpublished_candidates"])
    return p
