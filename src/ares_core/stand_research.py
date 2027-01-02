"""Explicit single-operator fixture research lifecycle; never an implicit model service.

Separate from native admission. All source samples and independent answer keys
remain in private owner state. Only synthetic material may enter the optional
K05 HTTP route in this first stand path. No background dispatch, publication,
activation or replay; each operation has a separate local operator command.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import contextmanager
from dataclasses import asdict
from datetime import timedelta
import hashlib
import os
from pathlib import Path
import stat
import time
from urllib.parse import urlsplit
from uuid import uuid4, UUID, uuid5

from .contracts import canonical_json, content_digest, load_json, validate_id
from .domains.rules import ref
from .downstream_checks import check_catalog
from .downstream_research import verify_staged
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits
from .experiment_admission import CaseClock, ExperimentAdmission, ProviderPlan, CONTEXT_RESULT_LIMIT
from .gateway import ModelGateway, RoutePolicy
from .knowledge_registry import KnowledgeError
from .stand_knowledge_backend import configure_postgres, open_registry, KnowledgeBackendError
from .knowledge_pilot import _Policy
from .llm_provider import LEGACY_RULE_FORMATS
from .orchestration import LocalWorkflow
from .parser_controls import MAX_CONTROLS, evaluate_parser, parser_publication_gate, run_parser
from .parser_research import ParserResearchDomain
from .research_gateway import ResearchProviderConfig
from .research_material import ResearchMaterial
from .runtime_stand import RuntimeStand, _private_dir, _owned_file
from .scheduler import Scheduler
from .study_route import StudyRoute, _StudyBridge, _StudyHTTPProvider, measure_accounting
from .temporal_adapter import Binding
from ._f04 import timestamp

FORMAT = "ares.stand.research/1"
DOMAINS = ("parser", "normalization", "taxonomy")
CHECKS = ("positive", "negative", "boundary", "regression")


class StandResearchError(ValueError):
    """Stable local failure code, independent of protected input/provider text."""


def _need(ok, code):
    if not ok:
        raise StandResearchError("stand_research." + code)


def _json(value):
    return canonical_json(value).decode()


def _id():
    return str(uuid4())


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _document(body, digest, max_bytes=2*1024*1024):
    _need(type(body) is bytes and 0 < len(body) <= max_bytes and _sha(body) == digest,
          "approved_document_mismatch")
    return load_json(body)


def _read(path):
    """Read a bounded regular file once, no symlinks, pipes or unbounded reads."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        _need(stat.S_ISREG(st.st_mode) and st.st_size <= 2*1024*1024, "input_file")
        body = f.read(2*1024*1024 + 1)
    _need(len(body) <= 2*1024*1024, "input_file")
    return body


def _read_private(path):
    """New semantic owner documents must be owner-private before import."""
    fd=_owned_file(path,writable=False)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        _need(0<st.st_size<=2*1024*1024,"input_file")
        body=f.read(2*1024*1024+1)
    _need(len(body)==st.st_size,"input_file")
    return body


def _keys(doc, fields):
    _need(type(doc) is dict and set(doc) == set(fields.split()), "document_shape")


class StandResearch:
    """Private K01/F02 composition under the same exclusive RuntimeStand lock.

    The owner plan is written once before binding a task. Independent controls
    and the predeclared full Runtime suite are not provider context. A failed or
    uncertain dispatch is not reopened as a new model attempt by this adapter.
    """
    def __init__(self, stand, *, existing_knowledge=False):
        _need(type(stand) is RuntimeStand and stand._lock_fd is not None, "stand_required")
        self.stand = stand
        self.scope = stand.scope
        self.key = stand.session.scope_key
        self.root = stand.root / "research"
        if not existing_knowledge:
            self.root.mkdir(mode=0o700, exist_ok=True)
        _private_dir(self.root)
        with stand.session.atomic() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS stand_research_cases(
                scope TEXT NOT NULL, case_id TEXT NOT NULL, body TEXT NOT NULL,
                PRIMARY KEY(scope,case_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS stand_research_approved(
                scope TEXT NOT NULL, ref TEXT NOT NULL, purpose TEXT NOT NULL,
                PRIMARY KEY(scope,ref))""")
        self.registry = open_registry(stand,self._gate,require_existing=existing_knowledge)
        self.reader = self.registry.session(self.scope, stand.operator_id, roles=("auditor",))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.registry.close()

    def _actor(self, owner, role):
        # Independent roles and deterministic local principals; trust still
        # belongs to this single OS operator, not an independent organization.
        ident = str(uuid5(UUID(self.stand.operator_id), "research/" + owner + "/" + role))
        return self.registry.session(self.scope, ident, roles=(role,), domain=owner)

    def _case(self, cid):
        validate_id(cid)
        with self.stand.session.atomic() as db:
            row = db.execute("SELECT body FROM stand_research_cases WHERE scope=? AND case_id=?", (self.key, cid)).fetchone()
        _need(row is not None, "case_not_found")
        c = load_json(row[0])
        _need(c["case_id"] == cid and c["scope"] == self.scope and c["source"] == self.stand.source,
              "case_scope")
        return c

    def _save(self, c, *, new=False):
        with self.stand.session.atomic() as db:
            if new:
                db.execute("INSERT INTO stand_research_cases VALUES(?,?,?)", (self.key, c["case_id"], _json(c)))
            else:
                db.execute("UPDATE stand_research_cases SET body=? WHERE scope=? AND case_id=?",
                           (_json(c), self.key, c["case_id"]))

    def _trust(self, proof, purpose):
        # Only called after explicit owner approval and validated exact documents.
        _need(proof["scope"] == self.scope, "evidence_scope")
        with self.stand.session.atomic() as db:
            old = db.execute("SELECT purpose FROM stand_research_approved WHERE scope=? AND ref=?",
                             (self.key, _json(proof))).fetchone()
            _need(old is None or old[0] == purpose, "evidence_conflict")
            db.execute("INSERT OR IGNORE INTO stand_research_approved VALUES(?,?,?)",
                       (self.key, _json(proof), purpose))

    def _trusted(self, purpose):
        with self.stand.session.atomic() as db:
            return [load_json(r[0]) for r in db.execute(
                "SELECT ref FROM stand_research_approved WHERE scope=? AND purpose=?", (self.key, purpose))]

    def _gate(self, ctx):
        rec = ctx["candidate"]
        r = rec["ref"]
        if r["kind"] == "rule":
            trusted = self._trusted("owner_controls")
            if r["domain"] == "parser":
                if rec["content"].get("format")=="ares.parser/1.1.0":
                    from .parser_graph_controls import graph_publication_gate
                    return graph_publication_gate(ctx,trusted_controls=trusted,trusted_teaching=self._trusted("owner_parser_teaching"))
                return parser_publication_gate(ctx, trusted_controls=trusted)
            return verify_staged(ctx, trusted_controls=trusted)
        if r["kind"]=="component" and r["domain"]=="parser" and rec["content"].get("format")=="ares.parser.component/1.0.0":
            from .parser_component_controls import component_publication_gate
            return component_publication_gate(ctx,trusted_controls=self._trusted("owner_controls"),
                                              trusted_teaching=self._trusted("owner_parser_teaching"))
        from .stand_class_catalog import gate_asset
        semantic = gate_asset(self,ctx)
        if semantic is not None:return semantic
        if rec["content"].get("format") == "ares.taxonomy.module/1.0.0":
            from .downstream_module_catalog import verify_module_definition
            return verify_module_definition(ctx,trusted_controls=self._trusted("owner_module_controls"))
        if rec["content"].get("format") == "ares.research.dictionary/1.1.0":
            okay=False
            try:
                proof,=ctx["evidence"]
                data=proof["content"]
                deps=ctx["dependencies"]
                check_catalog("taxonomy",[rec,*deps])
                okay=(r["domain"]=="taxonomy" and r["kind"]=="dictionary" and
                      proof["ref"] in self._trusted("owner_class_catalog") and
                      data=={"format":"ares.local.class-catalog/1","class":rec["content"],
                             "module_refs":sorted((d["ref"] for d in deps),key=_json)} and
                      sorted(rec["dependencies"],key=_json)==data["module_refs"] and
                      all(not d["dependencies"] for d in deps) and not ctx["impacted"] and ctx["previous"] is None)
            except (ValueError, TypeError, KeyError):
                pass
            # Structural owner-approved catalog only; executable mapping still
            # needs its separate K04 frozen controls and full Rust bundle gate.
            return {"passed":bool(okay),"checks":dict.fromkeys(CHECKS,bool(okay)),
                    "validator":"local.class.catalog.exact","policy":"local.owner.catalog.v1"}
        # This is explicit operator import of semantic contracts, not rule
        # validation. Validate the complete known K04 catalog pair and bind
        # both exact identities and contents to an owner-approved receipt.
        okay = False
        try:
            e, = ctx["evidence"]
            data = e["content"]
            docs = data["catalog"]
            matches = [d for d in docs if all(d["ref"][k] == r[k] for k in ("scope","domain","kind","id","version"))
                       and d["content"] == rec["content"]]
            check_catalog(r["domain"], docs)
            okay = (e["ref"] in self._trusted("owner_catalog") and data["format"] == "ares.local.catalog/1"
                    and len(matches) == 1 and not ctx["dependencies"] and not ctx["impacted"]
                    and ctx["previous"] is None)
        except (ValueError, TypeError, KeyError):
            pass
        return {"passed": bool(okay), "checks": dict.fromkeys(CHECKS,bool(okay)),
                "validator": "local.catalog.exact", "policy": "local.owner.catalog.v1"}

    def _plan_file(self,cid):
        return self.root / ("plan-"+validate_id(cid)+".json")

    def _write_plan(self,cid,body,digest):
        path=self._plan_file(cid)
        if path.exists() or path.is_symlink():
            fd=_owned_file(path,writable=False)
            with os.fdopen(fd,"rb") as f:
                _need(f.read(len(body)+1)==body,"plan_file_conflict")
        else:
            # Same-operator exclusive lock protects rename; no partial final
            # file after interruption. A pre-rename orphan is private only.
            tmp=self.root / (".plan-"+_id()+".tmp")
            try:
                fd=_owned_file(tmp,create=True)
                with os.fdopen(fd,"wb") as f:
                    f.write(body);f.flush();os.fsync(f.fileno())
                os.rename(tmp,path)
                fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
                try:os.fsync(fd)
                finally:os.close(fd)
            finally:
                if tmp.exists():tmp.unlink()
        _need(_sha(body)==digest,"plan_file_conflict")

    def _load_plan(self, c):
        from .parser_owner_plan import load_owner_plan
        # Exact originally authorized snapshot. This is an owner-approved
        # bounded teaching example, not re-reading expired runtime RAW or
        # extending the RuntimeFlow buffer TTL.
        fd=_owned_file(self._plan_file(c["case_id"]),writable=False)
        with os.fdopen(fd,"rb") as f:
            body=f.read(2*1024*1024+1)
        _document(body,c["plan_sha256"])
        input_row = next(x for x in load_json(body)["training"] if x["provenance"] == "retained_observation")
        p = load_owner_plan(body, expected_sha256=c["plan_sha256"], scope=self.scope, source=c["source"],
            operator_id=self.stand.operator_id, feedback=c["feedback"], runtime_pin=c["previous_pin"],
            retained_raw=input_row["raw"])
        _need(p.blind_digest == c["blind_digest"], "plan_conflict")
        return p

    @contextmanager
    def _domain(self, c):
        p = self._load_plan(c)
        d = ParserResearchDomain(self.scope, **p.domain_kwargs(model_material_authorized=c["model_material"]),
                   competing_rules=self.stand.bundles.rules(c["previous_pin"])["parsers"],
                   catalog=self._actor("parser","researcher"), catalog_snapshot=c["catalog_snapshot"],
                   store_path=self.root / "parser.db")
        try:
            yield d
        finally:
            d.close()

    def prepare(self, plan_body, plan_sha256, suite_body, suite_sha256, *, model_material_authorized=False):
        """Freeze exact owner documents and bind one task, REQUESTED not READY."""
        from .parser_owner_plan import load_owner_plan
        raw_doc = _document(plan_body, plan_sha256)
        oid, attempt = raw_doc["observation_id"], raw_doc["attempt"]
        feedback = self.stand.feedback(oid, attempt)
        cid = feedback["feedback_ref"]["entity"]["id"]
        examples = _document(suite_body, suite_sha256)
        _need(type(model_material_authorized) is bool, "model_material")
        with self.stand.session.atomic() as db:
            row = db.execute("SELECT body FROM stand_research_cases WHERE scope=? AND case_id=?", (self.key,cid)).fetchone()
        if row:
            c = load_json(row[0])
            _need(c["plan_sha256"] == plan_sha256 and c["suite_sha256"] == suite_sha256 and
                  c["model_material"] == model_material_authorized, "plan_conflict")
            if c["task_id"]:
                return self.status(cid)
        else:
            observation = self.stand.observation(oid)
            _need(feedback["status"] == "awaiting_plan" and observation["attempt"] == attempt and
                  observation["outcome"] == "unknown_format" and observation["pin"] == self.stand.active_pin(),
                  "pending_observation_required")
            material_ok = lambda f: f == feedback
            retained = self.stand.read_failed_input(oid, attempt, authorize_material=material_ok)
            p = load_owner_plan(plan_body, expected_sha256=plan_sha256, scope=self.scope, source=self.stand.source,
                operator_id=self.stand.operator_id, feedback=feedback, runtime_pin=observation["pin"], retained_raw=retained)
            _need(not model_material_authorized or p.classification == "synthetic_fixture", "model_material")
            journal=self.stand.root/"fixture-uploads.db"
            if model_material_authorized and (journal.exists() or journal.is_symlink()):
                self._fixture_origin(p)
            _need(len(p.controls) + len(p.blind_controls) <= MAX_CONTROLS, "combined_control_limit")
            # This first path adds a new family. Existing active native rules
            # are not rewritten or silently repinned to a proposed version.
            _need(p.rule_id not in {r["id"] for r in self.stand.bundles.rules(observation["pin"])["parsers"]},
                  "active_family_upgrade_requires_reconcile")
            _need(type(examples) is list and 0 < len(examples)<=256, "suite_shape")
            ids=set()
            for e in examples:
                _keys(e,"id category raw source scope observation_id expected")
                _need(e["id"] not in ids and e["category"] in {"positive","negative","boundary"}
                      and type(e["raw"]) is str and e["source"]==self.stand.source and e["scope"]==self.scope,
                      "suite_shape")
                ids.add(e["id"]);validate_id(e["observation_id"])
                ex=e["expected"]
                _need(type(ex) is dict and ex.get("outcome") in {"complete","unknown_format","ambiguous_parser",
                    "parser_error","normalization_error","taxonomy_error"} and type(ex.get("diagnostics")) is list,
                    "suite_shape")
                _keys(ex,"outcome diagnostics core modules" if ex["outcome"]=="complete" else "outcome diagnostics")
                _need((e["category"]!="positive" or ex["outcome"]=="complete") and
                      (e["category"]!="negative" or ex["outcome"]!="complete"),"suite_shape")
            _need(not any(e["raw"] in p.training for e in examples), "suite_training_overlap")
            baseline=self.stand.bundles.evidence(observation["pin"])["examples"]
            byid={e["id"]:e for e in examples}
            _need(all(byid.get(e["id"])==e for e in baseline),"suite_regression_missing")
            base_ids={e["id"] for e in baseline}
            additions=[e for e in examples if e["id"] not in base_ids]
            _need({e["category"] for e in additions}=={"positive","negative","boundary"} and
                  len({e["raw"] for e in additions})==len(additions) and
                  all(e["raw"] not in {b["raw"] for b in baseline} for e in additions),
                  "suite_new_family_coverage")
            suite = self.stand.bundles.freeze_examples(self.scope,self.stand.source,examples)
            self._write_plan(cid,plan_body,plan_sha256)
            c = {"case_id": cid, "scope": self.scope, "source": self.stand.source, "feedback": feedback,
                 "plan_sha256": plan_sha256,
                 "blind_digest": p.blind_digest,"suite_sha256": suite_sha256,"suite_digest":suite,
                 "previous_pin":observation["pin"],"catalog_snapshot":self.reader.snapshot(),
                 "model_material":model_material_authorized,"task_id":None,"run":None,
                 "parser_release":None,"bundle":None}
            self._save(c,new=True)
        with self._domain(c) as domain:
            task = self.stand.bind_parser(oid,attempt,domain,authorize_material=lambda f: f["feedback_ref"] == feedback["feedback_ref"])
            c["task_id"] = task["task_id"]
            self._save(c)
        return self.status(cid)

    def _ledger(self, task):
        # Read-only actual F04 rows; no provider construction or redispatch.
        with self.stand.session.atomic() as db:
            available = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='f04_call'").fetchone()
            if not available:
                return []
            return [{"call_id":r[0],"state":r[1]} for r in db.execute(
                "SELECT call_id,state FROM f04_call WHERE scope=? AND task_id=? ORDER BY call_id",(self.key,task))]

    def status(self,cid):
        c = self._case(cid)
        task = self.stand.session.get_task(c["task_id"]) if c["task_id"] else None
        receipt = self.stand.feedback(c["feedback"]["observation_id"],c["feedback"]["attempt"])
        return {"format":FORMAT,"case_id":cid,"scope":self.scope,"source":c["source"],"feedback":receipt,
                "plan_sha256":c["plan_sha256"],"blind_digest":c["blind_digest"],"suite_digest":c["suite_digest"],
                "task_id":c["task_id"],"task_state":task["state"] if task else None,"run":c["run"],
                "calls":self._ledger(c["task_id"]) if task else [],"parser_release":c["parser_release"],
                "bundle":c["bundle"],"active_pin":self.stand.active_pin()}

    def _fixture_origin(self,p):
        from .fixture_ingress import read_fixture_manifest, FixtureError
        origin=self.stand.flow.ingress_origin(self.scope,p.observation_id)
        try:
            m=read_fixture_manifest(self.stand.root/"fixture-uploads.db",scope=self.scope,
                source=self.stand.source,upload_id=origin["upload_id"],operator_id=self.stand.operator_id,
                runtime_stream_id=origin["runtime_stream_id"])
        except FixtureError:
            raise StandResearchError("stand_research.synthetic_origin_required") from None
        _need(origin["source"]==p.source and origin["input_digest"]==p.input_sha256 and
              m["classification"]==p.classification=="synthetic_fixture" and
              0<=origin["position"]<m["row_count"],"synthetic_origin_required")
        return content_digest(m)

    def _synthetic_origin(self,c):
        return self._fixture_origin(self._load_plan(c))

    async def run(self,cid,route,*,authorize_route,authorize_external_model=False,temporal_client=None,worker_approval_deadline_epoch=None):
        """One explicit run. A later invocation observes, never reissues effects."""
        c = self._case(cid)
        _need(not c.get("k18_case_id"),"coordinated_case_reserved")
        if c["run"] is not None:
            return self.status(cid)
        _need(type(route) is StudyRoute and authorize_route is True and c["model_material"] and
              self._load_plan(c).classification == "synthetic_fixture", "route_not_authorized")
        # Loopback is the default accepted route. HTTPS requires an additional
        # explicit operator egress decision and an environment-only credential.
        # The exact route config file is hash-approved at the CLI boundary.
        u = urlsplit(route.config.endpoint)
        loopback=(u.scheme=="http" and u.hostname in {"127.0.0.1","::1"} and
                  route.config.route_kind=="customer_local" and route.config.allow_loopback_http)
        external=(u.scheme=="https" and not route.config.allow_loopback_http and
                  route.config.route_kind in {"customer_provider","community_hosted"} and
                  route.credential is None)
        _need(type(authorize_external_model) is bool and (loopback or (external and authorize_external_model)),
              "external_model_not_authorized")
        origin_digest=self._synthetic_origin(c) if external or worker_approval_deadline_epoch is not None else None
        _need(c["task_id"] and self.stand.session.get_task(c["task_id"])["state"] in {"REQUESTED","READY"},
              "task_not_runnable")
        oid, attempt = c["feedback"]["observation_id"], c["feedback"]["attempt"]
        _need(self.stand.observation(oid)["availability"]=="retained" and self.stand.active_pin()==c["previous_pin"],
              "observation_no_longer_pending")
        route_digest = _route_digest(route)
        if worker_approval_deadline_epoch is not None:
            _need(type(worker_approval_deadline_epoch) is int and loopback and
                  not authorize_external_model and temporal_client is None and
                  worker_approval_deadline_epoch-time.time()>=route.admission.case_timeout_seconds,
                  "worker_approval_deadline")
        # Durable one-shot intent before *any* possible HTTP request. If the
        # host dies before a result, explicit observation/reconciliation only.
        c["run"]={"route_digest":route_digest,"state":"started","engine":"temporal" if temporal_client else "local",
                  "external_model_authorized":bool(external and authorize_external_model),
                  "synthetic_origin_manifest_digest":origin_digest}
        if worker_approval_deadline_epoch is not None:
            c["run"]["worker_approval_deadline_epoch"]=worker_approval_deadline_epoch
        self._save(c)
        with self._domain(c) as domain, ResearchMaterial(self.root/"turns.db",self.scope) as material:
            task=self.stand.ready_parser(c["task_id"],domain)
            task_ref={"scope":self.scope,"kind":"task","id":task["task_id"]}
            owner=self.stand.session
            host=_LocalHost(route,owner,material,self.root,task_ref,worker_approval_deadline_epoch=worker_approval_deadline_epoch)
            worker_id=_id()
            worker=self.stand.store.session(self.scope,worker_id,roles=("worker","domain"),domain="parser")
            policy=_Policy(task_ref,worker_id,self.stand.operator_id,host.route_ref,domain)
            def engine_for(_task,admission):
                bridge=_StudyBridge(host.workflow,material,domain,admission,host.route_ref,host.provider,
                    policy=policy,max_input_tokens=route.admission.input_tokens,
                    max_output_tokens=route.admission.output_tokens,host=host)
                n,tools=route.study_model_ceiling(),route.study_tool_ceiling()
                return AgentEngine(worker,domain,bridge,policy=policy,limits=EngineLimits(max_model_calls=n,
                    max_tool_calls=tools,context_results=min(tools,CONTEXT_RESULT_LIMIT),
                    max_corrections=route.admission.finish_corrections))
            try:
                if temporal_client is not None:
                    result=await self.stand.run_temporal_task(task["task_id"],Binding(host.workflow,engine_for,worker_id,
                        ttl_seconds=route.admission.case_timeout_seconds+150),client=temporal_client,
                        wait_seconds=min(3600,route.admission.case_timeout_seconds+30))
                    c["run"]["wait_timed_out"]=result["wait_timed_out"]
                else:
                    admission=host.scheduler.start(task["task_id"],_id(),expected_revision=task["revision"],
                        operation_id=_id(),executor_id=worker_id,ttl_seconds=route.admission.case_timeout_seconds+150)
                    # F03/F04 are the authoritative state/budget/unknown fences.
                    for _ in range(route.study_model_ceiling()+route.study_tool_ceiling()+4):
                        now=owner.get_task(task["task_id"])
                        if now["state"] not in {"RUNNING","VALIDATING","VALIDATED"}: break
                        host.workflow.run_engine(engine_for(now,admission),task["task_id"],admission,max_steps=4)
                c["run"]["state"]="returned"
            finally:
                # No automatic resume. Persist ledger and revoke context grant.
                try:
                    c["run"]["accounting"]=measure_accounting(host.workflow,host.gateway,[task["task_id"]],route.config.currency)
                    c["run"]["http_handoffs"]=host.provider.attempts
                    self._save(c)
                finally:
                    material.revoke_task(task["task_id"])
        return self.status(cid)

    def publish_parser(self,cid):
        c=self._case(cid)
        _need(not c.get("k18_case_id") and c["run"] is not None,"task_binding")
        return self._publish_parser_terminal(c)

    def _publish_parser_terminal(self,c):
        """Trusted terminal handoff after one-shot intent or K18 proof."""
        cid=c["case_id"]; tid=c["task_id"]
        task=self.stand.session.get_task(tid)
        membership=self.stand.reconciler.task_binding(tid)
        _need(membership["feedback_ref"]==c["feedback"]["feedback_ref"] and membership["source"]==c["source"] and
              membership["owner_domain"]=="parser", "task_binding")
        _need(all(r["state"] in {"settled","released"} for r in self._ledger(tid)), "uncertain_model_effect")
        _need(task["state"]=="SUCCEEDED" and len(task["result_refs"])==1 and task["evidence_refs"], "terminal_required")
        # A finished F03 candidate is not a release; independently see exact
        # candidate, teaching applicability and withheld owner controls.
        with self._domain(c) as d:
            terminal=task["result_refs"][0]
            native=d.rule_for_candidate(tid,terminal)
            p=self._load_plan(c)
            peers=self.stand.bundles.rules(c["previous_pin"])["parsers"]
            _need(all(run_parser(native,r,source=self.stand.source,competing_rules=peers).get("parser")==ref(native)
                      for r in p.training), "teaching_failed")
            _need(evaluate_parser(native,p.controls,competing_rules=peers)["passed"] and
                  p.evaluate_blind(native,competing_rules=peers)["passed"],"independent_controls_failed")
            writer=self._actor("parser","researcher"); pub=self._actor("parser","publisher")
            if terminal["entity"]["kind"]=="release":
                selected=writer.resolve_version(terminal)
                _need(writer.head("rule",selected["id"])==selected,"release_not_current")
            else:
                doc={"target":native["id"],"cases":p.controls+p.blind_controls}
                key=content_digest(doc)
                proof=writer.record_evidence("controls."+key,kind="controls",content=doc,operation_id="freeze."+key)
                self._trust(proof,"owner_controls")
                selected=writer.stage(kind="rule",id=native["id"],version=native["version"],title=native["id"],
                    description="Owner-approved local Parser research",tags=[self.stand.source],content=native,
                    evidence=[proof],operation_id="stage."+tid)
                pub.publish(selected,expected_head=None,operation_id="publish."+tid)
            binding=self.stand.reconciler.bind_publication(tid,writer,selected,read_validated_rule=d.rule_for_candidate)
            _need(c["parser_release"] is None or c["parser_release"]==binding["registry_ref"],"publication_conflict")
            c["parser_release"]=binding["registry_ref"];self._save(c)
        return self.status(cid)

    def _owner_parser_asset(self,body,digest,*,graph):
        """Explicit protected first-release import, no model or task success claim."""
        from .domains.parser_graph import COMPONENT_FORMAT, GRAPH_FORMAT, component_definition_shape, parser_graph_limits
        from .domains.rules import parser_shape
        from .parser_graph_knowledge import (component_children,graph_roots,graph_limits,
                                             resolve_components,direct_component_pins)
        from .parser_component_controls import freeze_component_doc,disjoint_component_docs
        from .parser_graph_controls import freeze_graph_doc,disjoint_docs,target_for
        doc=_document(body,digest);_keys(doc,"scope source operator_id asset dependencies teaching controls")
        _need((doc["scope"],doc["source"],doc["operator_id"])==(self.scope,self.stand.source,self.stand.operator_id),"catalog_scope")
        asset,teaching,controls,deps=(doc[k] for k in ("asset","teaching","controls","dependencies"))
        _need(type(deps) is list and len(deps)==len(set(map(_json,deps))) and len(deps)<=32,"parser_asset_dependencies")
        if graph:
            _need(asset["format"]==GRAPH_FORMAT and asset["source"]==self.stand.source,"parser_asset_format")
            parser_shape(asset);limits=parser_graph_limits(asset);target=target_for(asset); roots=graph_roots(asset)
            freeze_graph_doc(teaching,scope=self.scope,target=target,teaching=True)
            freeze_graph_doc(controls,scope=self.scope,target=target);disjoint_docs(teaching,controls)
            kind="rule"
        else:
            _need(asset["format"]==COMPONENT_FORMAT,"parser_asset_format")
            limits=graph_limits(controls["limits"]);component_definition_shape(asset,limits)
            target={k:asset[k] for k in ("id","version","kind")};roots=component_children(asset)
            freeze_component_doc(teaching,scope=self.scope,target=target,limits=limits,teaching=True)
            freeze_component_doc(controls,scope=self.scope,target=target,limits=limits);disjoint_component_docs(teaching,controls)
            kind="component"
        records={};visiting=set()
        def read(pin):
            key=_json(pin)
            if key in records:return
            _need(pin["scope"]==self.scope and pin["domain"]=="parser" and pin["kind"]=="component" and
                  key not in visiting and len(visiting)+len(records)<limits.max_components,"parser_asset_dependencies")
            _need(self.reader.head("component",pin["id"],domain="parser")==pin,"parser_asset_stale")
            rec=self.reader.read(pin);_need(rec["ref"]==pin,"parser_asset_dependencies")
            visiting.add(key)
            for child in rec["dependencies"]:read(child)
            visiting.remove(key);records[key]=rec
        for pin in deps:read(pin)
        material=list(records.values())
        _need(sorted(deps,key=_json)==direct_component_pins(roots,material,self.scope),"parser_asset_dependencies")
        resolve_components(material,roots,limits=limits,scope=self.scope,exact=True)
        writer=self._actor("parser","researcher");pub=self._actor("parser","publisher")
        proofs=[]
        for value,evidence_kind,purpose in ((controls,"controls","owner_controls"),(teaching,"research","owner_parser_teaching")):
            key=content_digest(value)
            proof=writer.record_evidence("parser-owner."+key,kind=evidence_kind,content=value,operation_id="freeze-parser-owner."+key)
            self._trust(proof,purpose);proofs.append(proof)
        pin=writer.stage(kind=kind,id=asset["id"],version=asset["version"],title=asset["id"],
            description="Explicit protected owner Parser asset",tags=sorted({self.stand.source,"parser"}),
            content=asset,dependencies=deps,evidence=proofs,operation_id="stage-parser-owner."+digest)
        head=writer.head(kind,pin["id"])
        _need(head is None or head==pin,"catalog_upgrade_requires_reconcile")
        pub.publish(pin,expected_head=None,operation_id="publish-parser-owner."+pin["digest"])
        return {"published":pin,"validation":"independent_parser_graph" if graph else "independent_parser_component",
                "model_calls":0,"activated":False}

    def publish_parser_component(self,body,digest):
        return self._owner_parser_asset(body,digest,graph=False)

    def publish_parser_graph(self,body,digest):
        return self._owner_parser_asset(body,digest,graph=True)

    def publish_graph_task(self,domain,task_id,*,authorize,approved_controls_digest,approved_teaching_digest):
        """Explicit dedicated graph terminal publication and exact K06 binding."""
        from .parser_graph_research import GraphParserResearchDomain,publish_graph_terminal
        from .knowledge_registry import to_version_ref
        _need(type(domain) is GraphParserResearchDomain and domain.scope==self.scope and callable(authorize),"graph_task")
        binding=self.stand.reconciler.task_binding(task_id)
        _need(binding["owner_domain"]=="parser" and binding["source"]==self.stand.source,"graph_task")
        writer=self._actor("parser","researcher");pub=self._actor("parser","publisher")
        for proof,digest,purpose in ((domain.controls_ref,approved_controls_digest,"owner_controls"),
                                    (domain.teaching_ref,approved_teaching_digest,"owner_parser_teaching")):
            _need(proof["scope"]==self.scope and content_digest(writer.read_evidence(proof)["content"])==digest,
                  "approved_document_mismatch")
            self._trust(proof,purpose)
        published=publish_graph_terminal(self.stand.session,domain,writer,pub,task_id,authorize=authorize,
                                        expected_head=domain.expected_head)
        pin=published["registry_ref"]
        def exact(tid,candidate):
            _need(tid==task_id and writer.resolve_version(candidate)==pin and
                  candidate==to_version_ref(pin,published=candidate["entity"]["kind"]=="release"),"graph_task")
            return writer.read(pin)["content"]
        self.stand.reconciler.bind_publication(task_id,writer,pin,read_validated_rule=exact)
        return published

    def publish_module(self,body,digest):
        """Owner-authored independent module definition and typed controls."""
        from .domains.rules import module_definition_shape
        doc=_document(body,digest)
        _keys(doc,"scope source operator_id definition controls")
        _need(doc["scope"]==self.scope and doc["source"]==self.stand.source and
              doc["operator_id"]==self.stand.operator_id,"catalog_scope")
        definition,controls=doc["definition"],doc["controls"]
        module_definition_shape(definition)
        _keys(controls,"format scope target cases")
        _need(controls["format"]=="ares.taxonomy.module-controls/1.0.0" and controls["scope"]==self.scope and
              controls["target"]=={k:definition[k] for k in ("id","version")},"module_controls")
        writer=self._actor("taxonomy","researcher");pub=self._actor("taxonomy","publisher")
        k=content_digest(controls)
        proof=writer.record_evidence("module-controls."+k,kind="controls",content=controls,operation_id="freeze-module."+k)
        self._trust(proof,"owner_module_controls")
        r=writer.stage(kind="dictionary",id=definition["id"],version=definition["version"],title=definition["id"],
            description=definition["description"],tags=sorted({self.stand.source,"taxonomy","module"}),
            content=definition,evidence=[proof],operation_id="stage-module."+digest)
        head=writer.head("dictionary",r["id"])
        _need(head is None or head==r,"catalog_upgrade_requires_reconcile")
        pub.publish(r,expected_head=None,operation_id="publish-module."+r["digest"])
        return {"published":r,"validation":"independent_module_controls","model_calls":0}

    def publish_semantic_class(self,body,digest):
        """Explicit source-neutral class definition with independent controls."""
        from .stand_class_catalog import publish_semantic_class
        return publish_semantic_class(self,body,digest)

    def verify_xp_class(self,body,digest):
        """Read exact approved XP candidate class metadata; no publication."""
        from .stand_class_catalog import verify_xp_class
        return verify_xp_class(self,body,digest)

    def _publish_class_catalog(self,doc,digest):
        """Separate explicit semantic class/source mapping over exact modules."""
        _keys(doc,"scope source operator_id owner class module_refs")
        _need(doc["scope"]==self.scope and doc["source"]==self.stand.source and
              doc["operator_id"]==self.stand.operator_id and doc["owner"]=="taxonomy","catalog_scope")
        cls,refs=doc["class"],doc["module_refs"]
        _need(type(refs) is list and 1<=len(refs)<=29,"catalog_shape")
        _need(len(set(map(_json,refs)))==len(refs),"catalog_shape")
        deps=[self.reader.read(r) for r in refs]
        class_id=cls["contract_id"];class_version=cls["contract_version"]
        check_catalog("taxonomy",[{"ref":{"scope":self.scope,"domain":"taxonomy","kind":"dictionary",
            "id":class_id,"version":class_version},"content":cls},*deps])
        writer=self._actor("taxonomy","researcher");pub=self._actor("taxonomy","publisher")
        proof_doc={"format":"ares.local.class-catalog/1","class":cls,"module_refs":sorted(refs,key=_json)}
        k=content_digest(proof_doc)
        proof=writer.record_evidence("class-catalog."+k,kind="research",content=proof_doc,operation_id="freeze-class."+k)
        self._trust(proof,"owner_class_catalog")
        r=writer.stage(kind="dictionary",id=class_id,version=class_version,title=class_id,
            description="Owner-approved class source contract",tags=sorted({self.stand.source,"taxonomy","class"}),
            content=cls,dependencies=refs,evidence=[proof],operation_id="stage-class."+digest)
        head=writer.head("dictionary",r["id"])
        _need(head is None or head==r,"catalog_upgrade_requires_reconcile")
        pub.publish(r,expected_head=None,operation_id="publish-class."+r["digest"])
        return {"published":[r],"module_refs":sorted(refs,key=_json),"validation":"owner_class_contract"}

    def publish_catalog(self,body,digest):
        """Explicit owner-approved semantic assets; legacy or exact v1.1 class."""
        doc=_document(body,digest)
        if type(doc) is dict and "class" in doc:
            from .semantic_class import SOURCE_FORMAT
            if type(doc["class"]) is dict and doc["class"].get("format")==SOURCE_FORMAT:
                from .stand_class_catalog import publish_semantic_source
                return publish_semantic_source(self,doc,digest)
            return self._publish_class_catalog(doc,digest)
        _keys(doc,"scope source operator_id owner catalog")
        owner=doc["owner"]
        _need(doc["scope"]==self.scope and doc["source"]==self.stand.source and
              doc["operator_id"]==self.stand.operator_id and owner in DOMAINS[1:],"catalog_scope")
        assets=doc["catalog"]
        _need(type(assets) is list and len(assets)==2,"catalog_shape")
        for a in assets:
            _keys(a,"kind id version title description tags content")
        docs=[{"ref":{**{k:a[k] for k in ("kind","id","version")},"domain":owner,"scope":self.scope},
                "content":a["content"]} for a in assets]
        check_catalog(owner,docs)
        writer=self._actor(owner,"researcher");pub=self._actor(owner,"publisher")
        proof_doc={"format":"ares.local.catalog/1","catalog":docs}
        k=content_digest(proof_doc)
        proof=writer.record_evidence("catalog."+k,kind="research",content=proof_doc,operation_id="freeze."+k)
        self._trust(proof,"owner_catalog")
        selected=[]
        for a in assets:
            r=writer.stage(**a,evidence=[proof],operation_id="stage."+content_digest(a))
            head=writer.head(r["kind"],r["id"])
            _need(head is None or head==r,"catalog_upgrade_requires_reconcile")
            # Idempotent operation, never approves a different candidate.
            pub.publish(r,expected_head=None,operation_id="publish."+r["digest"])
            selected.append(r)
        return {"published":selected}

    def publish_descendant(self,cid,body,digest):
        """Owner-authored native descendant and independent K04 stage evidence.

        No downstream model run is claimed. The supplied exact native upstream
        pin is not rewritten and controls are not manufactured from the rule.
        """
        c=self._case(cid);_need(not c.get("k18_case_id"),"coordinated_case_reserved");doc=_document(body,digest)
        _keys(doc,"scope source operator_id case_id owner rule controls")
        owner=doc["owner"]; controls=doc["controls"]; rule=doc["rule"]
        _need(doc["case_id"]==cid and doc["scope"]==self.scope and doc["source"]==self.stand.source and
              doc["operator_id"]==self.stand.operator_id and owner in DOMAINS[1:] and c["parser_release"],
              "descendant_scope")
        _keys(controls,"format scope target owner upstream_ref catalog_refs training frozen")
        up=controls["upstream_ref"];uprec=self.reader.read(up)
        _need(controls["scope"]==self.scope and controls["owner"]==owner and
              controls["target"]=={k:rule[k] for k in ("id","version")} and
              (up==c["parser_release"] if owner=="normalization" else
               c["parser_release"] in uprec["dependencies"] and up["domain"]=="normalization"),
              "descendant_upstream")
        base_group={"normalization":"normalizers","taxonomy":"taxonomies"}[owner]
        _need(rule["id"] not in {r["id"] for r in self.stand.bundles.rules(c["previous_pin"])[base_group]},
              "active_family_upgrade_requires_reconcile")
        writer=self._actor(owner,"researcher");pub=self._actor(owner,"publisher")
        k=content_digest(controls)
        proof=writer.record_evidence("controls."+k,kind="controls",content=controls,operation_id="freeze."+k)
        self._trust(proof,"owner_controls")
        r=writer.stage(kind="rule",id=rule["id"],version=rule["version"],title=rule["id"],
            description="Owner-authored local descendant",tags=[self.stand.source],content=rule,
            dependencies=[up,*controls["catalog_refs"]],evidence=[proof],operation_id="stage."+digest)
        pub.publish(r,expected_head=None,operation_id="publish."+r["digest"])
        return {"release":r,"validation":"independent_k04","model_calls":0}

    def assemble(self,cid,releases):
        c=self._case(cid)
        _need(not c.get("k18_case_id"),"coordinated_case_reserved")
        return self._assemble(c,releases)

    def _assemble(self,c,releases):
        cid=c["case_id"]
        _need(type(releases) is list and 3<=len(releases)<=96 and c["parser_release"] in releases and
              len(set(map(_json,releases)))==len(releases) and
              all(type(r) is dict and r.get("kind")=="rule" and r.get("scope")==self.scope for r in releases) and
              {r["domain"] for r in releases}==set(DOMAINS),"unresolved_descendants")
        norms=[r for r in releases if r["domain"]=="normalization" and
               c["parser_release"] in self.reader.read(r)["dependencies"]]
        # Additional explicitly selected current rule refs can retain a previous
        # v1.1 mapping with exact module closure. This case still needs an actual
        # descendant chain from its published Parser, not an unrelated bundle.
        _need(bool(norms) and any(n in self.reader.read(t)["dependencies"] for n in norms
              for t in releases if t["domain"]=="taxonomy"),"unresolved_descendants")
        expected=sorted(releases,key=_json)
        if c["bundle"] is not None:
            _need(c["bundle"]["rule_refs"]==expected,"assembly_conflict")
            return self.status(cid)
        _need(self.stand.active_pin()==c["previous_pin"],"active_pin_changed")
        assembly=self.stand.reconciler.admit(self.reader,self.stand.bundles,self.stand.source,releases,
            suite_digest=c["suite_digest"],previous_pin=c["previous_pin"])
        _need(assembly["rule_refs"]==expected,"assembly_conflict")
        c["bundle"]=assembly;self._save(c)
        return self.status(cid)

    def activate(self,cid,expected_bundle_id,operation_id):
        c=self._case(cid)
        _need(c["bundle"] is not None and expected_bundle_id==c["previous_pin"]["bundle_id"],"assembly_required")
        self.stand.activate_knowledge(self.reader,c["bundle"]["pin"],expected_bundle_id=expected_bundle_id,operation_id=operation_id)
        return self.status(cid)

    def replay(self,cid,expected_bundle_id,operation_id,*,validate_complete=None):
        c=self._case(cid);feedback=c["feedback"]
        _need(c["bundle"] is not None and c["bundle"]["pin"]["bundle_id"]==expected_bundle_id,"assembly_required")
        result=self.stand.replay(feedback["observation_id"],feedback["attempt"],pin=c["bundle"]["pin"],operation_id=operation_id,validate_complete=validate_complete)
        # Explicit result metadata only, never the event/RAW payload.
        return {"case_id":cid,**{k:result[k] for k in ("observation_id","attempt","outcome","availability","pin")},
                "feedback":self.stand.feedback(feedback["observation_id"],feedback["attempt"])}


class _WorkerApprovalClock(CaseClock):
    """The monotonic case limit AND the independently approved wall deadline."""
    def __init__(self,admission,deadline):
        super().__init__(admission)
        self.approval_deadline=deadline

    def remaining(self):
        return min(super().remaining(),max(0.0,self.approval_deadline-time.time()))


class _LocalHost:
    """Reuse K05 StudyRoute's explicit deadline/budget/actual HTTP adapters.

    StudyTrace's closed experiment manifest is not fabricated for a stand case.
    K05 private material journal and F02/F04 receipts retain exact actions and
    usage; this additional private journal retains only call latency counters.
    """
    def __init__(self,route,owner,material,directory,task_ref,*,worker_approval_deadline_epoch=None):
        self.route,self.owner,self.material=route,owner,material
        self.clock=CaseClock(route.admission) if worker_approval_deadline_epoch is None else _WorkerApprovalClock(route.admission,worker_approval_deadline_epoch)
        self.trace=self
        self.scheduler=Scheduler(owner,{"research":1})
        self.provider=_StudyHTTPProvider(route,material,self.clock,self)
        key="stand-"+task_ref["id"]
        self.gateway=ModelGateway(owner,self.scheduler,providers={key:self.provider},context_access=self.provider.access,
                    lease_seconds=int(route.config.timeout_seconds)+20,platform_admin=True)
        # Initial installation-level limits are not silently reset by later
        # research. Each exact route has its own independently approved cap.
        for dimension,bucket in (("provider",key),("tenant",owner.scope["tenant_id"]),("payer",route.config.payer)):
            with owner.atomic() as db:
                existing=db.execute("SELECT 1 FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?",
                    (owner.scope["installation_id"],dimension,self.gateway._bucket(dimension,bucket))).fetchone()
            if existing is None:
                self.gateway.set_limits(dimension,bucket,route.limits())
        cfg=route.config
        self.route_ref=self.gateway.install_route(RoutePolicy(_id(),"parser",key,cfg.model,cfg.route_kind,cfg.payer,
                    ("synthetic",),route.limits(route.study_model_ceiling()),customer_authorized=route.customer_authorized))
        self.workflow=LocalWorkflow(owner,self.scheduler,self.gateway)
        self._task=task_ref
        material.authorize_task(task_ref,self.route_ref,"parser",synthetic_authorized=True,
            available_until=timestamp(self.gateway.clock()+timedelta(seconds=route.admission.case_timeout_seconds+30)))
        with owner.atomic() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS stand_research_latency(scope TEXT,call_id TEXT,ms INTEGER,
                        PRIMARY KEY(scope,call_id))""")

    def record_latency(self,call_id,ms):
        with self.owner.atomic() as db:
            db.execute("INSERT OR IGNORE INTO stand_research_latency VALUES(?,?,?)",(self.owner.scope_key,call_id,ms))

    def capture(self,domain,task_ref,route_ref):
        _need(task_ref==self._task and route_ref==self.route_ref,"route_scope")
        # Durable F02 effect and F04 ledger are already authoritative. No
        # external trace service, no raw prompt/public artifact.
        self.workflow.reconcile(task_ref["id"])


def _route_digest(route):
    # Preserve the exact archived digest for legacy routes. A new capability
    # set is explicitly pinned as canonical JSON; never silently drop it or
    # replace it with the default legacy formats.
    cfg=asdict(route.config)
    formats=cfg.pop("supported_rule_formats",LEGACY_RULE_FORMATS)
    if formats!=LEGACY_RULE_FORMATS:
        cfg["supported_rule_formats"]=list(formats)
    return content_digest({"config":cfg,"admission":asdict(route.admission),
        "max_cost":route.max_cost,"max_call_cost":route.max_call_cost,
        "max_input_total":route.max_input_total,"max_output_total":route.max_output_total,
        "customer_authorized":route.customer_authorized})


def _route(body,digest):
    doc=_document(body,digest,32*1024)
    _keys(doc,"config admission max_cost max_call_cost max_input_total max_output_total customer_authorized")
    a=doc["admission"]
    a={**a,"plan":ProviderPlan(**a["plan"])}
    config=doc["config"]
    _need(type(config) is dict,"route_config")
    if "supported_rule_formats" in config:
        formats=config["supported_rule_formats"]
        _need(type(formats) is list,"route_config")
        config={**config,"supported_rule_formats":tuple(formats)}
    cfg=ResearchProviderConfig(**config)
    return StudyRoute(config=cfg,admission=ExperimentAdmission(**a),allowed_endpoint=cfg.endpoint,
        max_cost=doc["max_cost"],max_call_cost=doc["max_call_cost"],max_input_total=doc["max_input_total"],
        max_output_total=doc["max_output_total"],synthetic_authorized=True,customer_authorized=doc["customer_authorized"],
        included_plan_authorized=False,owner_public_key=None,owner_fingerprint=None,credential=None,run_rate_gate=None)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--root",required=True,type=Path);p.add_argument("--runtime",type=Path)
    subs=p.add_subparsers(dest="command",required=True)
    def approve(q,name):
        q.add_argument("--"+name,required=True,type=Path)
        q.add_argument("--"+name+"-sha256",required=True)
    q=subs.add_parser("configure-knowledge-postgres");q.add_argument("--schema",required=True)
    q=subs.add_parser("prepare");approve(q,"plan");approve(q,"suite")
    q.add_argument("--allow-synthetic-model-material",action="store_true")
    q=subs.add_parser("publish-catalog");approve(q,"catalog")
    q=subs.add_parser("publish-module");approve(q,"module")
    q=subs.add_parser("publish-semantic-class");approve(q,"semantic-class")
    q=subs.add_parser("verify-xp-class");approve(q,"metadata")
    for command in ("publish-parser-component","publish-parser-graph"):
        q=subs.add_parser(command);approve(q,"asset")
    for command in ("status","run","publish-parser","publish-descendant","assemble","activate","replay"):
        q=subs.add_parser(command);q.add_argument("--case-id",required=True)
        if command=="run":
            approve(q,"route");q.add_argument("--authorize-route",action="store_true")
            q.add_argument("--authorize-external-model",action="store_true",
                           help="explicit additional synthetic-only HTTPS egress approval; no customer data")
            q.add_argument("--temporal-address",help="explicit local host:port")
        if command=="publish-descendant":approve(q,"descendant")
        if command=="assemble":approve(q,"releases")
        if command in {"activate","replay"}:
            q.add_argument("--expected-bundle-id",required=True);q.add_argument("--operation-id",required=True)
    a=p.parse_args(argv)
    try:
        if a.command=="configure-knowledge-postgres":
            with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
                result=configure_postgres(stand,a.schema)
            print(_json(result));return 0
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand, StandResearch(stand) as svc:
            cmd=a.command;cid=getattr(a,"case_id",None)
            if cmd=="prepare":
                result=svc.prepare(_read(a.plan),a.plan_sha256,_read(a.suite),a.suite_sha256,
                                   model_material_authorized=a.allow_synthetic_model_material)
            elif cmd=="publish-catalog":
                body=_read(a.catalog)
                doc=_document(body,a.catalog_sha256)
                from .semantic_class import SOURCE_FORMAT
                if type(doc) is dict and type(doc.get("class")) is dict and doc["class"].get("format")==SOURCE_FORMAT:
                    _need(_read_private(a.catalog)==body,"input_file")
                result=svc.publish_catalog(body,a.catalog_sha256)
            elif cmd=="publish-module":result=svc.publish_module(_read(a.module),a.module_sha256)
            elif cmd=="publish-semantic-class":result=svc.publish_semantic_class(_read_private(a.semantic_class),a.semantic_class_sha256)
            elif cmd=="verify-xp-class":result=svc.verify_xp_class(_read_private(a.metadata),a.metadata_sha256)
            elif cmd in {"publish-parser-component","publish-parser-graph"}:
                # The owner asset document contains protected teaching/control
                # examples: same explicit private-file policy as the stand.
                fd=_owned_file(a.asset,writable=False)
                with os.fdopen(fd,"rb") as f:body=f.read(2*1024*1024+1)
                result=getattr(svc,cmd.replace("-","_"))(body,a.asset_sha256)
            elif cmd=="run":
                async def execute():
                    client=None
                    if a.temporal_address:
                        from temporalio.client import Client
                        u=urlsplit("//"+a.temporal_address)
                        _need(u.hostname in {"127.0.0.1","::1","localhost","temporal"} and u.port and not
                              (u.username or u.password or u.path or u.query or u.fragment),"local_temporal_only")
                        client=await Client.connect(a.temporal_address)
                    return await svc.run(cid,_route(_read(a.route),a.route_sha256),authorize_route=a.authorize_route,
                        authorize_external_model=a.authorize_external_model,temporal_client=client)
                result=asyncio.run(execute())
            elif cmd=="publish-descendant":result=svc.publish_descendant(cid,_read(a.descendant),a.descendant_sha256)
            elif cmd=="assemble":result=svc.assemble(cid,_document(_read(a.releases),a.releases_sha256))
            elif cmd in {"activate","replay"}:result=getattr(svc,cmd)(cid,a.expected_bundle_id,a.operation_id)
            else:result=getattr(svc,cmd.replace("-","_"))(cid)
        print(_json(result));return 0
    except (StandResearchError,KnowledgeBackendError) as exc:
        print(_json({"error":str(exc)}));return 1
    except Exception:
        # No provider body, credentials, paths, source material or exception
        # strings reflected. Private owner receipts remain in the stand root.
        print(_json({"error":"stand_research.operation_rejected"}));return 1


if __name__=="__main__":
    raise SystemExit(main())
