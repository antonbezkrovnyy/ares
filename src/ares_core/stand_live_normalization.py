"""Owner-reviewed Parser -> Normalization contour on the actual V2 stand.

No lexical-only approval, RAW reread, implicit activation, unapproved catalog
or retry after an uncertain worker. Explicit plan and distinct HTTPS authority
are required; synthetic decisions are a separate fixture capability.
"""
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from ._f04 import timestamp
from .contracts import canonical_json, content_digest, digest_bytes, load_json, validate_contract, validate_id
from .domains.rules import token, version, ref
from .downstream_checks import check_samples
from .downstream_research import DownstreamResearchDomain, _report
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits
from .gateway import ModelGateway, Limits, RoutePolicy
from .knowledge_pilot import _Policy
from .normalization_native_preview import verify_native_controls, native_normalization_stage
from .orchestration import LocalWorkflow
from .research_gateway import ResearchBridge, ResearchScriptProvider
from .research_material import ResearchMaterial
from .research_reconcile import TaskPlan
from .scheduler import Scheduler
from .stand_family_parser import budget_check
from .stand_learning import need, now, is_digest, js
from .stand_parser_round_https import _limit_row, _provider_quota, _transition_row

FORMAT = "ares.local.stand.live-normalization/1"
RECEIPT = "ares.local.stand.live-normalization-receipt/1"
SYNTHETIC = "synthetic_fixture"
DERIVED = "live_derived_teaching"
FIELDS = set("format scope source operator_id case_id classification feedback_ref parser_task_id parser_release_ref catalog_refs normalizer_id version training validation blind expires_at_epoch budget parent_policy_digest".split())
SCHEMA = """CREATE TABLE IF NOT EXISTS stand_live_normalization(
scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,case_id TEXT NOT NULL,
body TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,case_id))"""
STATES = {"intent", "started", "blocked", "needs_reconcile", "published"}


def uid():
    return str(uuid4())


def _key(stand, cid):
    return stand.session.scope_key, stand.source, stand.operator_id, validate_id(cid)


def _row(stand, cid):
    with stand.session.atomic() as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stand_live_normalization'").fetchone() is None:return None
        row = db.execute("SELECT body,digest FROM stand_live_normalization WHERE scope=? AND source=? AND operator_id=? AND case_id=?", _key(stand, cid)).fetchone()
    if row is None:
        return None
    r = load_json(row[0])
    need(r["format"] == RECEIPT and r["case_id"] == cid and r["state"] in STATES and
         r["scope"] == stand.scope and r["source"] == stand.source and r["operator_id"] == stand.operator_id
         and content_digest(r) == row[1], "normalization_receipt_integrity")
    return r


def _save(stand, r, *, new=False, **changes):
    n = {**r, **changes}
    need(n["state"] in STATES, "normalization_receipt_state")
    with stand.session.atomic() as db:
        if new:
            db.execute(SCHEMA)
            db.execute("INSERT INTO stand_live_normalization VALUES(?,?,?,?,?,?)", (*_key(stand,n["case_id"]), js(n), content_digest(n)))
        else:
            changed = db.execute("UPDATE stand_live_normalization SET body=?,digest=? WHERE scope=? AND source=? AND operator_id=? AND case_id=? AND digest=?",
                                 (js(n), content_digest(n), *_key(stand,n["case_id"]), content_digest(r))).rowcount
            need(changed == 1, "normalization_receipt_conflict")
    return n


def _release(reader, pin, owner):
    need(pin["scope"] == reader.scope and pin["domain"] == owner and pin["kind"] == "rule", "normalization_upstream_scope")
    record = reader.read(pin)
    gate = reader.release_receipt(pin)
    need(record["ref"] == pin and reader.head("rule", pin["id"], domain=owner) == pin
         and gate["passed"] is True and gate["checks"] and all(v is True for v in gate["checks"].values()), "normalization_unverified_release")
    return record


def _binding(stand, reader, task_id, pin, owner, feedback_ref):
    record = _release(reader, pin, owner)
    t = stand.session.get_task(task_id)
    member = stand.reconciler.task_binding(task_id)
    need(member == {"source": stand.source, "feedback_ref": feedback_ref, "owner_domain": owner}
         and t["state"] == "SUCCEEDED" and len(t["result_refs"]) == 1 and t["evidence_refs"]
         and not stand.session.list_pending_effects(task_id), "normalization_unverified_upstream_task")
    with stand.session.atomic() as db:
        row = db.execute("SELECT binding FROM k06_publications WHERE scope=? AND task=?", (stand.session.scope_key, task_id)).fetchone()
    need(row is not None, "normalization_upstream_unpublished")
    b = load_json(row[0])
    need(b["registry_ref"] == pin and b["candidate"] == t["result_refs"][0]
         and b["evidence"] == t["evidence_refs"] and b["native"] == ref(record["content"]), "normalization_upstream_binding")
    return record


def _plan(stand, body, sha, *, authorize, current_plan):
    need(authorize is True and type(body) is bytes and 0 < len(body) <= 4*1024*1024 and is_digest(sha) and digest_bytes(body) == sha
         and callable(current_plan), "normalization_plan_approval")
    p = load_json(body)
    need(type(p) is dict and set(p) == FIELDS and p["format"] == FORMAT
         and all(p[k] == getattr(stand,k) for k in ("scope","source","operator_id"))
         and p["classification"] in (SYNTHETIC, DERIVED) and token(p["normalizer_id"]) and version(p["version"])
         and type(p["expires_at_epoch"]) is int and now() < p["expires_at_epoch"] <= now()+86400, "normalization_plan_binding")
    validate_id(p["case_id"]);validate_id(p["parser_task_id"])
    feedback = validate_contract("VersionRef",p["feedback_ref"])
    need(feedback == p["feedback_ref"] and feedback["entity"]["scope"] == stand.scope
         and (is_digest(p["parent_policy_digest"]) if p["classification"] == DERIVED else p["parent_policy_digest"] is None), "normalization_plan_binding")
    budget_check(p["budget"],scripted=p["classification"]==SYNTHETIC)
    # A trusted owner port must re-read exact approved independent evidence
    # (not a model-produced pass boolean) on every fence. Explicit approval of
    # the exact plan is the same OS owner trust boundary as StandResearch.
    need(current_plan(deepcopy(p),sha) is True,"normalization_independent_controls_required")
    return p


def read_normalization_handoff(stand, case_id, reader):
    """Authoritative current handoff for Taxonomy, not caller-provided flags."""
    stand.session.authorize("normalization.live.read")
    r = _row(stand,case_id)
    need(r is not None and r["state"] == "published" and r["proof"] is not None, "normalization_handoff_missing")
    p = r["proof"]
    need(p["validation"]["passed"] is True and p["blind"]["passed"] is True
         and p["validation"]["artifact_digest"] == p["blind"]["artifact_digest"]
         and p["validation"]["runtime_digest"] == p["blind"]["runtime_digest"], "normalization_handoff_proof")
    parser = _binding(stand,reader,r["parser_task_id"],r["parser_release_ref"],"parser",r["feedback_ref"])
    normalizer = _binding(stand,reader,r["task_id"],r["normalization_release_ref"],"normalization",r["feedback_ref"])
    need(r["parser_release_ref"] in normalizer["dependencies"]
         and normalizer["content"]["parser"] == ref(parser["content"])
         and p["candidate_digest"] == content_digest(normalizer["content"]), "normalization_handoff_dependency")
    # Check current exact published dependency closure, including graph assets and
    # semantic catalog pins; a superseded peer cannot launch Taxonomy.
    seen=set();todo=[*parser["dependencies"],*normalizer["dependencies"]]
    while todo:
        x=todo.pop();key=(x["domain"],x["kind"],x["id"],x["digest"])
        if key in seen:continue
        seen.add(key);need(len(seen)<=256,"normalization_handoff_closure_bound")
        need(reader.head(x["kind"],x["id"],domain=x["domain"])==x,"normalization_handoff_dependency_stale")
        todo.extend(reader.read(x)["dependencies"])
    # K06 binding and K01 native candidate/content consistency checked above.
    return {"case_id":case_id,"task_id":r["task_id"],"candidate_ref":r["candidate_ref"],"feedback_ref":r["feedback_ref"],"parser_task_id":r["parser_task_id"],
            "parser_release_ref":r["parser_release_ref"],"normalization_release_ref":r["normalization_release_ref"],
            "normalization_proof_digest":content_digest(p),"native_parity":True,
            "semantic_controls_verified":True,"activation_authority":False}


def _local_caps(gateway, resource, payer, limits):
    # Synthetic fixtures may not increase, replace or consume a live account.
    needed = [("provider",resource),("tenant",gateway.scope["tenant_id"]),("payer",payer)]
    with gateway.session.atomic() as db:
        entries = [_limit_row(db,gateway,d,k) for d,k in needed]
        if all(x is None for x in entries):
            for d,k in needed:
                gateway.set_limits(d,k,limits,expected_revision=0)
        else:
            from dataclasses import asdict
            actual=[load_json(x["body"]) for x in entries if x is not None]
            wanted=asdict(limits)
            need(len(actual)==3 and actual[0]==actual[1]==actual[2] and actual[0]["max_cost"]==wanted["max_cost"] and
                 all(actual[0][k]>=v for k,v in wanted.items() if k!="max_cost"),
                 "normalization_synthetic_shared_quota_conflict")


def run_live_normalization(stand,svc, *, plan_body, plan_sha256, authorize,current_plan,
                           approval_digest=None,secret_directory=None,synthetic_decide=None):
    """One bounded run with durable metadata receipt. No automatic RAW access.

    plan_body is private owner-approved capture envelopes + distinct frozen
    validation and blind expectations. current_plan is an independent trusted
    source/evidence readback, not a model or remote caller callback. This is a
    serial owner API, not an unattended daemon or arbitrary CLI payload.
    """
    stand.session.require_role("owner");stand.session.authorize("normalization.live.approve")
    need(svc.stand is stand, "normalization_owner_binding")
    p = _plan(stand,plan_body,plan_sha256,authorize=authorize,current_plan=current_plan)
    cid,owner,b = p["case_id"],"normalization",p["budget"]
    scripted=p["classification"]==SYNTHETIC
    need((scripted and callable(synthetic_decide) and approval_digest is None and secret_directory is None)
         or (not scripted and synthetic_decide is None and is_digest(approval_digest) and secret_directory is not None), "normalization_route_approval")
    old=_row(stand,cid)
    if old is not None:
        need(old["plan_sha256"]==plan_sha256 and old["route_approval_digest"]==approval_digest,"normalization_plan_conflict")
        if old["state"] in ("intent","started"):
            old=_save(stand,old,state="needs_reconcile",reason="uncertain_prior_attempt")
        if old["state"]=="published":read_normalization_handoff(stand,cid,svc.reader)
        return old
    reader=svc.reader
    upstream=_binding(stand,reader,p["parser_task_id"],p["parser_release_ref"],"parser",p["feedback_ref"])
    need(upstream["content"]["source"]==stand.source, "normalization_source")
    end=min(p["expires_at_epoch"],now()+b["lease_seconds"])
    def current():
        need(now()<end and current_plan(deepcopy(p),plan_sha256) is True and
             _binding(stand,reader,p["parser_task_id"],p["parser_release_ref"],"parser",p["feedback_ref"])==upstream,
             "normalization_plan_stale")
        for pin in p["catalog_refs"]:
            need(pin["scope"]==stand.scope and reader.head(pin["kind"],pin["id"],domain=pin["domain"])==pin,
                 "normalization_catalog_stale")
        return True
    current()
    writer,publisher=svc._actor(owner,"researcher"),svc._actor(owner,"publisher")
    r={"format":RECEIPT,"scope":stand.scope,"source":stand.source,"operator_id":stand.operator_id,"case_id":cid,
       "plan_sha256":plan_sha256,"classification":p["classification"],"feedback_ref":p["feedback_ref"],
       "route_approval_digest":approval_digest,"parent_policy_digest":p["parent_policy_digest"],"material_digest":content_digest(p["training"]),
       "parser_task_id":p["parser_task_id"],"parser_release_ref":p["parser_release_ref"],
       "task_id":None,"candidate_ref":None,"normalization_release_ref":None,"proof":None,"state":"intent","reason":None,
       "activation_authority":False}
    # Validate independent lanes before the first durable dispatch intent.
    from .downstream_checks import check_catalog
    cat=check_catalog(owner,[writer.read(x) for x in p["catalog_refs"]])
    parser=upstream["content"]
    need(len(canonical_json([p["training"],p["validation"],p["blind"]]))<=2*1024*1024,"normalization_controls_bounds")
    check_samples(owner,p["training"],p["validation"],p["parser_release_ref"],parser,parser,catalog=cat)
    check_samples(owner,p["training"],p["blind"],p["parser_release_ref"],parser,parser,catalog=cat)
    a=[x["upstream"] for x in p["validation"]];other=[x["upstream"] for x in p["blind"]]
    need(not ({x["observation_id"] for x in a} & {x["observation_id"] for x in other}) and
         not ({content_digest(x["stage"]) for x in a} & {content_digest(x["stage"]) for x in other}),
         "normalization_control_overlap")
    r=_save(stand,r,new=True)
    try:
        with ExitStack() as stack:
            domain=DownstreamResearchDomain(writer,owner=owner,rule_id=p["normalizer_id"],version=p["version"],upstream_ref=p["parser_release_ref"],
                      catalog_refs=p["catalog_refs"],training=p["training"],frozen=p["validation"],state_path=svc.root/("live-normalization-"+cid+".db"),
                      allow_model_material=True,typed_requirements=True)
            stack.callback(domain.close)
            current()
            if scripted:
                mat=stack.enter_context(ResearchMaterial(":memory:",stand.scope))
                def decide(view):
                    current()
                    serialized=canonical_json(view)
                    need(all(canonical_json(row["upstream"]["stage"]) not in serialized for row in p["validation"]+p["blind"]),
                         "normalization_withheld_exposure")
                    return synthetic_decide(deepcopy(view))
                provider=ResearchScriptProvider(mat,decide)
                resource="research"
                scheduler=Scheduler(stand.session,{"research":1})
                gateway=ModelGateway(stand.session,scheduler,providers={resource:provider},context_access=provider.access,platform_admin=True)
                lim=Limits(1,b["model_calls"],b["model_calls"]*b["max_input_tokens"],b["model_calls"]*b["max_output_tokens"],{"currency":"USD","amount":"0"})
                _local_caps(gateway,resource,provider.config.payer,lim)
                route=gateway.install_route(RoutePolicy(uid(),owner,resource,provider.config.model,provider.config.route_kind,provider.config.payer,("synthetic",),lim))
                Bridge=ResearchBridge
            else:
                from .stand_downstream_https import DerivedHTTPSHost, DerivedBridge
                from .provider_egress_gate import resource
                src={"format":"ares.live.derived-teaching/1","scope":stand.scope,"source":stand.source,"operator_id":stand.operator_id,
                     "domain":owner,"parent_policy_digest":p["parent_policy_digest"],"case_id":cid,"upstream_ref":p["parser_release_ref"],
                     "material_digest":content_digest(p["training"]),"expires_at_ms":end*1000}
                host=stack.enter_context(DerivedHTTPSHost(stand,domain=owner,approval_digest=approval_digest,secret_directory=Path(secret_directory),
                    source=src,current=current,plan_sha256=plan_sha256,suite_sha256=content_digest([p["validation"],p["blind"]]),authorize=True))
                mat,provider=host.material,host.provider
                scheduler=Scheduler(stand.session)
                gateway=ModelGateway(stand.session,scheduler,providers={resource(provider.account_id):provider},context_access=provider.access)
                with stand.session.atomic() as db:
                    ep,*_=host.gate._current(db)
                    q=_provider_quota(ep)
                    need(b["max_input_tokens"]+b["max_output_tokens"]<=ep["plan"]["context_tokens"] and
                         b["max_output_tokens"]<=ep["plan"]["max_completion_tokens"] and
                         b["model_calls"]<=q["max_calls"] and b["model_calls"]*b["max_input_tokens"]<=q["max_input_tokens"] and
                         b["model_calls"]*b["max_output_tokens"]<=q["max_output_tokens"],"normalization_live_budget")
                    entries=[_limit_row(db,gateway,d,k) for d,k in (("provider",resource(provider.account_id)),("tenant",stand.scope["tenant_id"]),("payer",provider.config.payer))]
                    need(all(x is not None for x in entries),"normalization_live_shared_quota")
                    need(all(entries[i]["revision"]==1 and load_json(entries[i]["body"])==q for i in (0,2)),"normalization_live_shared_quota")
                    transition=_transition_row(db,host.gate,ep)
                    if transition:
                        a,receipt,_=transition
                        need(q==a["provider_quota"] and entries[1]["revision"]==receipt["new_revision"] and
                             load_json(entries[1]["body"])==a["new_tenant_limits"],"normalization_live_shared_quota")
                    else:need(entries[1]["revision"]==1 and load_json(entries[1]["body"])==q,"normalization_live_shared_quota")
                lim=Limits(1,b["model_calls"],b["model_calls"]*b["max_input_tokens"],b["model_calls"]*b["max_output_tokens"],q["max_cost"])
                route=gateway.install_route(host.route_policy(uid(),lim))
                Bridge=DerivedBridge
            workflow=LocalWorkflow(stand.session,scheduler,gateway)
            task=stand.reconciler.related_task(p["feedback_ref"]["entity"]["id"],owner,TaskPlan.for_domain(domain))
            tid=task["task_id"]
            need(task["state"]=="REQUESTED" and task["trigger_ref"]==p["feedback_ref"],"normalization_task_already_bound")
            r=_save(stand,r,state="started",task_id=tid)
            task=stand.session.transition_task(tid,"READY",expected_revision=task["revision"],operation_id=uid())
            criterion=domain.task_inputs[-1]
            req=stand.reconciler.require_neighbor(workflow,tid,p["parser_task_id"],capability_kind="verified_upstream",criterion_ref=criterion)
            def recheck(_, crit, record):
                return current() and record==upstream and crit["criterion_ref"]==criterion
            task=stand.reconciler.close_neighbor(workflow,req["requirement_id"],reader,parent_recheck=recheck)
            need(task["state"]=="READY","normalization_dependency")
            tr={"kind":"task","id":tid,"scope":stand.scope};until=timestamp(datetime.fromtimestamp(end,timezone.utc))
            if scripted:
                mat.authorize_task(tr,route,owner,synthetic_authorized=True,available_until=until)
                stack.callback(mat.revoke_task,tid)
            else:
                host.bind(tr,route,available_until=until)
            worker=stand.store.session(stand.scope,uid(),roles=("worker","domain"),domain=owner)
            class Policy(_Policy):
                def authorize(self,**kwargs):
                    current()
                    return super().authorize(**kwargs)
            policy=Policy(tr,worker.principal_id,stand.session.principal_id,route,domain)
            lease=end-now()
            need(lease>0,"normalization_expired")
            adm=scheduler.start(tid,uid(),expected_revision=task["revision"],operation_id=uid(),ttl_seconds=lease,executor_id=worker.principal_id)
            class ProtectedBridge(Bridge):
                def _live_material(self,request,env):
                    super()._live_material(request,env)
                    serialized=canonical_json(env["view"])
                    need(all(canonical_json(row["upstream"]["stage"]) not in serialized for row in p["validation"]+p["blind"]),
                         "normalization_withheld_exposure")
            bridge=ProtectedBridge(workflow,mat,domain,adm,route,provider,policy=policy,max_input_tokens=b["max_input_tokens"],max_output_tokens=b["max_output_tokens"])
            el=EngineLimits(max_model_calls=b["model_calls"],max_tool_calls=b["tool_calls"],max_parallel_reads=1,
                            context_results=b["context_results"],context_evidence=b["context_evidence"],max_corrections=b["max_corrections"])
            for i in range(0,b["max_steps"],64):
                workflow.run_engine(AgentEngine(worker,domain,bridge,policy=policy,limits=el),tid,adm,max_steps=min(64,b["max_steps"]-i))
                task=stand.session.get_task(tid)
                if task["state"]!="RUNNING":break
            calls=workflow.reconcile(tid)["calls"]
            pending=stand.session.list_pending_effects(tid)
            clean=all(c["state"]=="settled" for c in calls) and not pending
            if task["state"]!="SUCCEEDED" or not clean:
                return _save(stand,r,state="blocked" if clean and task["state"] in ("WAIT_INPUT","BLOCKED","FAILED") else "needs_reconcile",
                             reason="owner_research_incomplete")
            need(len(task["result_refs"])==1,"normalization_terminal")
            selected=writer.resolve_version(task["result_refs"][0])
            rec=writer.read(selected) if task["result_refs"][0]["entity"]["kind"]=="release" else writer.read_candidate(selected)
            rule=rec["content"]
            current()
            up,parser,cat=domain._authorized()
            components=domain._parser_components
            if any(not _report(owner,rule,up,parser,cat,p[lane],parser_components=components)["passed"] for lane in ("validation","blind")):
                return _save(stand,r,state="blocked",candidate_ref=selected,reason="normalization_independent_controls_failed")
            proof={lane:verify_native_controls(stand.runtime,stand.scope,parser,rule,p["parser_release_ref"],p[lane],
                   parser_components=components) for lane in ("validation","blind")}
            from .parser_study import _witness
            cp=stand.session.get_checkpoint(tid)["checkpoint"]
            if calls:
                witness=_witness(stand.session,domain,mat,route,tr,cp,history_limit=b["model_calls"])
                proof["tool_trace"]={"digest":content_digest(witness),"tools":[{"tool":x["tool"],"status":x["status"]} for x in witness["tools"]]}
            else:proof["tool_trace"]={"digest":None,"tools":[]}
            proof["candidate_digest"]=content_digest(rule);proof["model_calls"]=len(calls)
            proof["controls_ref"]=domain.controls_ref
            proof["candidate_ref"]=selected
            current()
            need(domain.controls_ref in rec["evidence"] or task["result_refs"][0]["entity"]["kind"]=="release","normalization_controls_binding")
            svc._trust(domain.controls_ref,"owner_controls")
            # No implicit replacement: target is a new rule or an exact reuse.
            release=stand.reconciler.publish_terminal(tid,writer,publisher)
            _release(reader,release,owner)
            r=_save(stand,r,state="published",candidate_ref=selected,normalization_release_ref=release,proof=proof)
            read_normalization_handoff(stand,cid,reader)
            return r
    except Exception:
        old=_row(stand,cid)
        if old and old["state"] in ("started","intent"):
            _save(stand,old,state="needs_reconcile",reason="owner_research_unconfirmed")
        raise
