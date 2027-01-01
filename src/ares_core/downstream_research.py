"""K04 independently owned Normalization and Taxonomy research tools (F03).

Authority comes from the caller's F03 policy, scoped K01 session and explicit,
fixed controls. Tool arguments are *only* bounded selectors. Slots, exact reads,
observations and rule bodies stay in a private local store. No model publish.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict
from threading import RLock
from uuid import UUID

from .contracts import ContractError, canonical_json, content_digest, validate_contract
from .domains.rules import DomainError, normalization_shape, parser_shape, ref, require, token, version as semver
from .downstream_checks import (CLASSES, DOMAINS, candidate_view, check_catalog, check_samples, gaps,
                                candidate_diagnostics, catalog_visible_fields, control_mismatch_codes,
                                native_candidate, projection)
from .downstream_examples import document_cases, document_catalog, document_rule
from .downstream_module_catalog import is_v11, MAX_MODULES, RULE_FORMAT
from .downstream_inspection import inspection_tools, inspect_tool, assess_case, OBSERVATION_BLOCKERS
from .engine_types import (Decision, DomainDescriptor, EngineError, NoEffect, Schema, ToolCall,
                           ToolDescriptor, ToolResult, Validation, checked_ref)
from .knowledge_registry import KnowledgeError, to_version_ref
from .knowledge_search import KnowledgeSearch
from .neighbor_requirements import capabilities as neighbor_capabilities, deficits as neighbor_deficits
from .research_feedback import FEEDBACK_TOOLS, FeedbackError, FeedbackJournal, descriptors as feedback_descriptors

REV = "1.0.0"
SLOT = {"type": "integer", "minimum": 0, "maximum": 7}
KIND = {"type": "string", "enum": ["rule", "capability", "dictionary"]}
FOCUS = {"type": "string", "enum": ["all", "target", "upstream", "catalog"]}
FLAG = {"type": "boolean"}
NUM = {"type": "integer", "minimum": 0, "maximum": 256}
PUB_GATE = "downstream-frozen/1.0.0"
PUB_GATE_MULTI = "downstream-frozen/1.1.0"
CONTROLS_MULTI = "ares.downstream.controls/1.1.0"
STAGES = {"normalization": "normalized", "taxonomy": "classified"}


def _clean(value):
    return json.loads(canonical_json(value))


def _fref(scope, kind, value):
    digest = content_digest(value)
    return {"entity": {"scope": deepcopy(scope), "kind": kind,
                       "id": str(UUID(hex=digest[:32], version=4))}, "revision": 1, "content_digest": digest}


def _schema(name, fields, revision=REV):
    return Schema(name, revision, {"type": "object", "properties": deepcopy(fields),
                              "required": list(fields), "additionalProperties": False})


def _descriptors(owner, scope, *, revision=REV, typed_requirements=False):
    row_types = [
        ("inspect", "read", {}, {"observations": NUM, "fields": NUM}),
        ("catalog", "read", {}, {"entries": NUM, "deficits": NUM}),
        ("search", "read", {"kind": KIND, "focus": FOCUS}, {"count": NUM, "complete": FLAG}),
        ("read_hit", "read", {"kind": KIND, "hit": SLOT, "focus": FOCUS}, {"found": FLAG}),
        ("draft", "draft_mutation", {"slot": SLOT}, {"slot": SLOT, "drafted": FLAG}),
        ("repair", "draft_mutation", {"slot": SLOT, "base": SLOT}, {"slot": SLOT, "drafted": FLAG}),
        ("preview", "validate", {"slot": SLOT}, {"compatible": FLAG, "accepted": NUM, "rejected": NUM,
            "training_fit": FLAG, "blockers": {"type":"array","items":{"type":"string","enum":list(OBSERVATION_BLOCKERS)},
                 "maxItems":len(OBSERVATION_BLOCKERS),"uniqueItems":True}}),
        ("test", "validate", {"slot": SLOT}, {"passed": FLAG, "positive": FLAG, "negative": FLAG,
                                             "boundary": FLAG, "checks": NUM, "training_fit": FLAG, "training_accepted": NUM,
                                             "training_rejected": NUM, "validation_scope":{"type":"string","enum":["frozen_controls"]},
                                             "blockers":{"type":"array","items":{"type":"string","enum":list(OBSERVATION_BLOCKERS)},
                                                  "maxItems":len(OBSERVATION_BLOCKERS),"uniqueItems":True}}),
        ("stage", "draft_mutation", {"slot": SLOT}, {"slot": SLOT, "staged": FLAG}),
        ("gap", "draft_mutation", {"index": {"type": "integer", "minimum": 0, "maximum": 63}},
         {"requested": FLAG}),
    ]
    if typed_requirements:
        row_types.extend([("propose_requirement","draft_mutation",{"slot":SLOT},
                           {"slot":SLOT,"proposed":FLAG,"count":NUM}),
                          ("withdraw_requirement","draft_mutation",{"slot":SLOT},
                           {"slot":SLOT,"cancelled":FLAG})])
    row_types += inspection_tools(owner)
    tools = []
    for name, effect, args, out in row_types:
        name = owner + "." + name
        inp, output = _schema(name + ".input", args, revision), _schema(name + ".output", out, revision)
        if "focus" in args:
            inp.body["required"].remove("focus")     # omitted = all, for metadata-only exploration
        pin = _fref(scope, "tool", {"id": name, "version": revision, "input": asdict(inp),
                                   "output": asdict(output), "effect": effect})
        tools.append(ToolDescriptor(name, revision, owner, effect, ("owner", "domain", "worker"), (),
                                    "local", "readback", pin, inp, output))
    tools.extend(feedback_descriptors(owner, scope))
    validator = _fref(scope, "validator", {"owner": owner, "version": revision, "policy": PUB_GATE_MULTI if revision == "1.1.0" else PUB_GATE})
    return DomainDescriptor(owner, REV, _fref(scope, "descriptor", {
        "owner": owner, "version": revision, "tools": [x.definition_ref for x in tools]}),
        _fref(scope, "instruction", {"owner": owner, "kind": "scoped_pinned_research", "version": revision}),
        validator, ("research_rule",), tuple(tools))


def _parser_for(owner, upstream_record, resolve):
    require(upstream_record["ref"]["kind"] == "rule" and
            upstream_record["ref"]["domain"] == DOMAINS[owner], "dependency.owner")
    if owner == "normalization":
        p = upstream_record
    else:
        normalizer = upstream_record["content"]
        normalization_shape(normalizer)
        matches = [r for r in upstream_record["dependencies"] if r["domain"] == "parser" and r["kind"] == "rule"]
        require(len(matches) == 1 and matches[0]["scope"] == upstream_record["ref"]["scope"], "dependency.parser")
        p = resolve(matches[0])
        require(normalizer["parser"] == ref(p["content"]) and normalizer["capture_schema"] ==
                p["content"]["capture_schema"], "dependency.parser")
    parser_shape(p["content"])
    if owner == "taxonomy":
        available = {f["name"] for f in p["content"]["captures"]}
        require(all(f["capture"] in available for f in upstream_record["content"]["fields"]), "dependency.capture")
    return p


def _report(owner, rule, upstream, parser, cat, frozen, *, diagnostics=None, visible_fields=(), parser_components=None):
    flags = {k: [] for k in CLASSES}
    failures = []
    candidate_notes, control_notes = [], set()
    try:
        view = candidate_view(owner, rule, upstream, parser, cat, parser_components=parser_components)
    except (DomainError, ValueError, KeyError, TypeError):
        view = None
        if diagnostics is not None:
            candidate_notes = candidate_diagnostics(owner, rule, upstream, cat, visible_fields=visible_fields)
            if not candidate_notes:
                candidate_notes = [{"code": "candidate.incompatible"}]
    for case in frozen:
        ok = False
        if view is not None:
            try:
                result = projection(owner, view, rule, upstream, parser, case["upstream"]["stage"])
                ok = canonical_json(result) == canonical_json(case["expected"])
            except (DomainError, ContractError, ValueError, KeyError, TypeError):
                if diagnostics is not None:
                    control_notes.add("control.execution_failed")
            else:
                if diagnostics is not None and not ok:
                    control_notes.update(control_mismatch_codes(owner, result, case["expected"]))
        flags[case["category"]].append(ok)
        if not ok:
            failures.append(case["id"])
    if diagnostics is not None:
        diagnostics.update(candidate_diagnostics=candidate_notes,
                           control_mismatch_codes=sorted(control_notes))
    groups = {key: bool(values) and all(values) for key, values in flags.items()}
    return {"passed": all(groups.values()), **groups, "checks": len(frozen),
            "suite_digest": content_digest(frozen), "native_digest": content_digest(rule),
            "validator": PUB_GATE_MULTI if is_v11(cat) else PUB_GATE, "failed_cases": failures}


def _training_report(owner, rule, upstream, parser, cat, training, *, visible_fields=(), parser_components=None):
    """Separate observation applicability; NOT the frozen validation verdict."""
    try:
        view=candidate_view(owner,rule,upstream,parser,cat,parser_components=parser_components)
        notes=[]
    except DomainError:
        view=None
        notes=candidate_diagnostics(owner,rule,upstream,cat,visible_fields=visible_fields) or [{"code":"candidate.incompatible"}]
    feedback,blockers=[],set()
    hits=0
    for i,row in enumerate(training):
        assessment,detail=assess_case(owner,row["stage"],upstream,cat)
        blockers.update(assessment["blockers"])
        result=None
        if view is not None:
            try:
                result=projection(owner,view,rule,upstream,parser,row["stage"])
            except (DomainError, ContractError, ValueError, KeyError, TypeError):
                pass
        accepted=result is not None and result["outcome"]==STAGES[owner]
        hits+=int(accepted)
        feedback.append({"sample":i,"observation_id":row["observation_id"],"projection":result,
                         "accepted":accepted,"observation_assessment":detail})
    return {"compatible":view is not None,"accepted":hits,"rejected":len(training)-hits,
            "training_fit":bool(training) and hits==len(training),"blockers":sorted(blockers)}, feedback, notes


def _inspection_material(owner,up,cat,training):
    # Compact direct guidance avoids forcing extra reads; detailed owner-local
    # status remains available on case_status for any permitted sample.
    material={"source_rule":up,"training":[e["stage"] for e in training]}
    assessments=[]
    for i,e in enumerate(training):
        data,detail=assess_case(owner,e["stage"],up,cat)
        missing=[r for r in detail["inputs"] if r["required"] and r.get("diagnostic_code")]
        assessments.append({"sample":i,**data,"blocking_inputs":missing[:4],"omitted_blocking_inputs":max(0,len(missing)-4)})
    with_assessments={**material,"case_assessments":assessments}
    return with_assessments if len(canonical_json(with_assessments))<=24_576 else {
        **material,"case_assessments":{"omitted":"size_limit","use":"case_status"}}


def verify_staged(ctx, *, trusted_controls):
    """K01 publication-time gate for rules; caller separately attests frozen control refs.

    Re-runs the independent controls; no trusted boolean from a model, test tool
    or previous report. Changed upstream or unresolved dependent upgrade blocks.
    """
    checks = {"positive": False, "negative": False, "boundary": False, "regression": False}
    validator = PUB_GATE
    try:
        entry, deps = ctx["candidate"], ctx["dependencies"]
        pin, rule = entry["ref"], entry["content"]
        owner, scope = pin["domain"], pin["scope"]
        require(pin["kind"] == "rule" and owner in DOMAINS, "candidate.owner")
        controls = [item for item in ctx["evidence"] if item["ref"]["kind"] == "controls"]
        require(len(controls) == 1 and controls[0]["ref"] in trusted_controls, "examples.untrusted")
        data = controls[0]["content"]
        multi = owner == "taxonomy" and rule.get("format") == RULE_FORMAT
        if multi:
            validator = PUB_GATE_MULTI
        require(data["format"] == (CONTROLS_MULTI if multi else "ares.downstream.controls/1.0.0")
                and data["owner"] == owner
                and data["target"] == {"id": pin["id"], "version": pin["version"]}
                and data["scope"] == scope, "examples.invalid")
        expected_refs = [data["upstream_ref"], *data["catalog_refs"]]
        require(all(r["scope"] == scope for r in expected_refs) and
                sorted(map(content_digest, expected_refs)) == sorted(content_digest(x["ref"]) for x in deps),
                "examples.pins")
        upstream_record = next(d for d in deps if d["ref"] == data["upstream_ref"])
        up = upstream_record["content"]
        resolve=lambda r: next(x for x in ctx["dependency_closure"] if x["ref"] == r)
        parser_record = _parser_for(owner, upstream_record, resolve)
        parser=parser_record["content"]
        components = None
        if parser.get("format")=="ares.parser/1.1.0":
            from .parser_graph_knowledge import resolve_graph_release
            _,components=resolve_graph_release(parser_record,resolve,scope=scope)
        cat = check_catalog(owner, [d for d in deps if d["ref"] in data["catalog_refs"]])
        require(multi == is_v11(cat), "catalog.format")
        check_samples(owner, data["training"], data["frozen"], data["upstream_ref"], up, parser, catalog=cat)
        native_candidate(owner, rule, pin["id"], pin["version"], up, parser)
        report = _report(owner, rule, up, parser, cat, data["frozen"], parser_components=components)
        checks.update({k: report[k] for k in CLASSES})
        # Full closure can require consumer reissue. K04 cannot authorize that.
        regression = not ctx["impacted"]
        for peer in ctx["peers"]:
            if peer["ref"]["kind"] != "rule" or peer["ref"]["domain"] != owner:
                continue
            other = peer["content"]
            if other["id"] == rule["id"] or other[DOMAINS[owner]] != rule[DOMAINS[owner]]:
                continue
            # One normalization per parser. Two classes may share normalized
            # input only when provably disjoint on this profile's enum condition.
            regression &= (owner == "taxonomy" and other["condition"]["field"] == rule["condition"]["field"]
                           and other["condition"]["equals"] != rule["condition"]["equals"])
        prev = ctx["previous"]
        if prev is not None:
            old = [e for e in ctx["previous_evidence"] if e["ref"]["kind"] == "controls"]
            regression &= (len(old) == 1 and old[0]["ref"] in trusted_controls)
            if regression:
                doc = old[0]["content"]
                regression &= (doc["format"] == data["format"] and
                               doc["upstream_ref"] == data["upstream_ref"] and
                               doc["catalog_refs"] == data["catalog_refs"])
                if regression:
                    check_samples(owner, doc["training"], doc["frozen"], data["upstream_ref"], up, parser, catalog=cat)
                    regression &= _report(owner, rule, up, parser, cat, doc["frozen"], parser_components=components)["passed"]
        checks["regression"] = bool(regression)
    except (DomainError, KeyError, ContractError, TypeError, ValueError, StopIteration):
        pass
    return {"passed": all(checks.values()), "validator": validator,
            "policy": "owner-pinned-local/1.1.0" if validator == PUB_GATE_MULTI else "owner-pinned-local/1.0.0",
            "checks": checks}


class _Vault:
    """Task/binding partitioned, opaque private local store. Not a transport."""
    def __init__(self, path, key):
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.execute("""CREATE TABLE IF NOT EXISTS k04_store(
            binding TEXT NOT NULL, task TEXT NOT NULL, member TEXT NOT NULL, value TEXT NOT NULL,
            PRIMARY KEY(binding, task, member))""")
        self.key, self.lock = key, RLock()

    @staticmethod
    def prepare(path):
        if str(path) == ":memory:":
            return
        try:
            fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                st = os.fstat(fd)
                require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
                        and st.st_nlink == 1 and not st.st_mode & 0o077, "research.private_store")
            finally:
                os.close(fd)
        except OSError:
            raise DomainError("research.private_store") from None

    @contextmanager
    def txn(self):
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield
                self.conn.commit()
            except BaseException:
                self.conn.rollback()
                raise

    def get(self, task, member):
        with self.lock:
            row = self.conn.execute("SELECT value FROM k04_store WHERE binding=? AND task=? AND member=?",
                                    (self.key, task, member)).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, task, member, value):
        encoded = canonical_json(value).decode()
        self.conn.execute("INSERT INTO k04_store VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
                          (self.key, task, member, encoded))
        require(canonical_json(self.get(task, member)) == encoded.encode(), "research.slot_conflict")

    def close(self):
        self.conn.close()


class DownstreamResearchDomain:
    """One immediate dependency, two pinned catalog contracts and one owner target.

    Registry session must be a scoped researcher for this domain. A separate
    trusted principal owns publication. No live calls, publishing or activation
    are exposed here. Caller-provided controls are deep-frozen on construction.
    """
    task_type = "research_rule"

    def __init__(self, session, *, owner, rule_id, upstream_ref, catalog_refs, training, frozen,
                 state_path, version=REV, allow_model_material=False, model_knowledge_refs=(), gap_sink=None,
                 typed_requirements=False):
        require(owner in DOMAINS and session.domain == owner and token(rule_id) and semver(version),
                "research.owner")
        self._session, self.owner, self.scope = session, owner, session.scope
        self.rule_id, self.version = rule_id, version
        self._upref, self._catrefs = _clean(upstream_ref), _clean(list(catalog_refs))
        require(self._upref["scope"] == self.scope and
                (len(self._catrefs) == 2 if owner == "normalization" else
                 2 <= len(self._catrefs) <= MAX_MODULES + 1) and
                len({content_digest(r) for r in self._catrefs}) == len(self._catrefs) and
                all(r["scope"] == self.scope for r in self._catrefs), "research.scope")
        self._training, self._frozen = _clean(training), _clean(frozen)
        up, parser, cat = self._resources()
        self._multi = is_v11(cat)
        check_samples(owner, self._training, self._frozen, self._upref, up, parser, catalog=cat)
        require(type(allow_model_material) is bool and isinstance(model_knowledge_refs, (tuple, list))
                and len(model_knowledge_refs) <= 32, "research.material")
        self._material = allow_model_material
        # A grant for this teaching task is not an export grant for every local
        # object that a broad metadata search might discover.
        self._model_refs = _clean([self._upref, *self._catrefs, *model_knowledge_refs])
        for pin in self._model_refs:
            require(pin["scope"] == self.scope, "research.scope")
            session.get_metadata(pin)
        self._gap_sink = gap_sink
        require(type(typed_requirements) is bool,"research.requirement_policy")
        self._typed_requirements=typed_requirements
        self.descriptor = _descriptors(owner, self.scope, revision="1.1.0" if self._multi else REV,
                                       typed_requirements=typed_requirements)
        self._tool = {d.tool_id: d for d in self.descriptor.tools}
        self._control_doc = {"format": CONTROLS_MULTI if self._multi else "ares.downstream.controls/1.0.0", "scope": self.scope,
                             "target": {"id": self.rule_id, "version": self.version}, "owner": self.owner,
                             "upstream_ref": self._upref, "catalog_refs": self._catrefs,
                             "training": self._training, "frozen": self._frozen}
        key = content_digest(self._control_doc)
        _Vault.prepare(state_path)   # fail before recording any inputs to a new task
        # This is trusted owner setup, before the model proposes any candidate.
        self._controls = session.record_evidence("controls." + key, kind="controls", content=self._control_doc,
                                                  operation_id="freeze." + key)
        self._vault = _Vault(state_path, content_digest({"controls": key, "goal": self.goal_criteria}))
        self._latest_task = None
        self._feedback = FeedbackJournal(self._vault.conn, self.scope, self.owner, self._vault.key,
                                         self.task_inputs, read_result=self.model_summary)

    def close(self):
        self._vault.close()

    @property
    def rule_format(self):
        """Trusted native format pin; F03 protocol itself remains 1.0.0."""
        return RULE_FORMAT if self._multi else f"ares.{self.owner}/1.0.0"

    @property
    def controls_ref(self):
        return deepcopy(self._controls)

    @property
    def task_inputs(self):
        return [to_version_ref(r, published=True) for r in [self._upref, *self._catrefs]] + [
            _fref(self.scope, "example_suite", self._controls)]

    @property
    def goal_criteria(self):
        return {"criterion": "research_pinned_downstream_rule", "owner": self.owner,
                "target": _fref(self.scope, "target", {"rule_id": self.rule_id, "version": self.version}),
                "controls_ref": self.task_inputs[-1],
                "disclosure_ref": _fref(self.scope, "policy", {"material": self._material, "allow": self._model_refs,
                    "neighbor_sink": self._gap_sink is not None,
                    **({"typed_requirements": True} if self._typed_requirements else {})})}

    def _resources(self):
        up = self._session.read(self._upref)
        p = _parser_for(self.owner, up, self._session.read)
        components=None
        if p["content"].get("format")=="ares.parser/1.1.0":
            from .parser_graph_knowledge import resolve_graph_release
            def current(pin):
                require(self._session.head(pin["kind"],pin["id"],domain=pin["domain"])==pin,"dependency.graph_stale")
                return self._session.read(pin)
            require(self._session.head("rule",p["ref"]["id"],domain="parser")==p["ref"],"dependency.graph_stale")
            try:
                _,components=resolve_graph_release(p,current,scope=self.scope)
            except (ValueError,KeyError,TypeError,RecursionError):
                raise DomainError("dependency.graph_closure") from None
        # Owner-only immutable closure, never included in catalog/material/tools.
        if hasattr(self,"_parser_components"):
            require(self._parser_components==components,"dependency.graph_changed")
        self._parser_components=components
        cat = check_catalog(self.owner, [self._session.read(r) for r in self._catrefs])
        if self.owner == "taxonomy":
            from .semantic_class import check_source_binding
            check_source_binding(cat, up["content"], p["content"])
        return up["content"], p["content"], cat

    def _authorized(self):
        docs = self._resources()
        proof = self._session.read_evidence(self._controls)
        require(canonical_json(proof["content"]) == canonical_json(self._control_doc), "examples.changed")
        return docs

    def _bound(self, t):
        return (t.get("owner_domain") == self.owner and t.get("scope") == self.scope and
                t.get("kind") == self.task_type and t.get("goal_criteria") == self.goal_criteria and
                t.get("input_refs") == self.task_inputs and not t.get("baseline_refs"))

    def _task(self, task_id):
        validate_contract("ID", task_id)
        require(self._vault.get(task_id, "bound") is True, "research.task_unbound")

    def find_existing(self, task):
        require(self._bound(task), "research.task_unbound")
        tid = validate_contract("ID", task["task_id"])
        up, p, cat = self._authorized()
        self._latest_task = tid
        with self._vault.txn():
            self._vault.put(tid, "bound", True)
        pin = self._session.head("rule", self.rule_id, domain=self.owner)
        if pin is None or pin["version"] != self.version:
            return None
        candidate = self._session.read(pin)
        if not self._dependencies_match(candidate):
            return None
        native_candidate(self.owner, candidate["content"], self.rule_id, self.version, up, p)
        if _report(self.owner, candidate["content"], up, p, cat, self._frozen, parser_components=self._parser_components)["passed"]:
            return to_version_ref(pin, published=True)
        return None

    def _dependencies_match(self, rec):
        return sorted(map(content_digest, rec["dependencies"])) == sorted(
            map(content_digest, [self._upref, *self._catrefs]))

    def proposal_context(self, task_id):
        if task_id is not None:
            self._task(task_id)
        up, _, cat = self._authorized()
        data = {"domain": self.owner, "rule_id": self.rule_id, "version": self.version, "upstream": deepcopy(up)}
        if self._multi:
            data["rule_format"] = RULE_FORMAT
            # Context carries only the exact authorized native ref allowlist;
            # module bodies/bindings remain behind protected catalog tools.
            data["module_refs"] = [deepcopy(a["module_ref"]) for a in cat["class"]["modules"]]
        return data

    def bind_proposal(self, task_id, step_id, slot, rule):
        """Trusted K05 post-settlement hook, deliberately NOT a model tool."""
        self._task(task_id)
        validate_contract("ID", step_id)
        require(type(slot) is int and 0 <= slot < 8, "research.slot")
        up, p, _ = self._authorized()
        proposal = _clean(rule)
        native_candidate(self.owner, proposal, self.rule_id, self.version, up, p)
        require((proposal.get("format") == RULE_FORMAT) == self._multi, "candidate.format")
        with self._vault.txn():
            self._vault.put(task_id, f"proposal.{slot}", {"step": step_id, "rule": proposal})

    def bind_neighbor_proposal(self,task_id,step_id,slot,requested):
        """Protected post-settlement owner hook; finite F03 slot arguments only."""
        self._task(task_id);validate_contract("ID",step_id)
        require(self._typed_requirements and type(slot) is int and 0<=slot<8,"research.requirement_policy")
        up,_,_=self._authorized()
        caps=neighbor_capabilities(self.owner,requested)
        require(neighbor_deficits(self.owner,caps,up)==caps,"research.no_gap")
        with self._vault.txn():
            self._vault.put(task_id,f"neighbor.binding.{slot}",{"step":step_id,"requested":caps})

    def bind_feedback(self, task_id, step_id, slot, feedback):
        self._task(task_id)
        self._authorized()
        with self._vault.txn():
            return self._feedback.bind(task_id, step_id, slot, feedback, authorized=self._material,
                                       corpora=(self._training, self._frozen))

    def read_feedback(self, task, slot, *, authorize, exact_ref=None):
        require(self._bound(task), "research.task_unbound")
        self._authorized()
        with self._vault.lock:
            return self._feedback.read_owner(task["task_id"], slot, authorize, exact_ref=exact_ref)

    def review_feedback(self, task, slot, **authority):
        require(self._bound(task), "research.task_unbound")
        self._authorized()
        with self._vault.txn():
            return self._feedback.review(task["task_id"], slot, **authority)

    def preconditions(self, task, tool_id, typed_args):
        require(self._bound(task), "research.task_unbound")
        self._authorized()
        basis = tuple(self.task_inputs)
        if tool_id == self.owner + ".report_feedback":
            with self._vault.lock:
                basis += self._feedback.preconditions(task["task_id"], typed_args["data"])
        return basis

    def _valid_call(self, call):
        self._task(call.task_id)
        d = self._tool.get(call.tool_id)
        pre = list(call.precondition_refs)
        pins = self.task_inputs
        valid_pre = (pre[:len(pins)] == pins and len(pre) in (len(pins)+1, len(pins)+2)
                     if call.tool_id == self.owner + ".report_feedback" else pre == pins)
        require(call.scope == self.scope and d and call.tool_ref == d.definition_ref and
                list(call.input_refs) == pins and valid_pre and
                d.input.check(call.typed_args["data"], "schema.invalid") == call.typed_args, "research.call")
        return d

    def _draft(self, task, slot):
        draft = self._vault.get(task, f"draft.{slot}")
        if draft is None:
            raise NoEffect("research.no_draft")
        return draft["rule"]

    def _receipt(self, call, d, data, *, material=None, refs=(), effect=None, reads=()):
        typed = d.output.check(data, "schema.invalid")
        rr = {"entity": {"scope": self.scope, "kind": "tool_result", "id": call.invocation_id}, "revision": 1,
              "content_digest": content_digest(typed)}
        result = ToolResult(deepcopy(data), rr, tuple(refs), effect)
        self._vault.put(call.task_id, "op." + call.operation_id, {"binding": self._intent(call),
                                                                  "result": {**asdict(result), "evidence_refs": list(result.evidence_refs)}})
        self._vault.put(call.task_id, "result." + call.invocation_id,
                        {"ref": rr, "data": data, "material": material if self._material else None, "reads": list(reads),
                         "feedback_tool": call.tool_id.split(".", 1)[1] if call.tool_id.split(".", 1)[1] in FEEDBACK_TOOLS else None})
        self._feedback.observe(call, rr)
        return result

    @staticmethod
    def _intent(call):
        return content_digest({"task": call.task_id, "invocation": call.invocation_id, "operation": call.operation_id,
                               "step": call.step_id, "tool": call.tool_ref, "args": call.typed_args,
                               "inputs": list(call.input_refs), "preconditions": list(call.precondition_refs)})

    def _prior(self, call):
        item = self._vault.get(call.task_id, "op." + call.operation_id)
        if item is None:
            return None
        require(item["binding"] == self._intent(call), "research.receipt_conflict")
        r = item["result"]
        self._feedback.recheck(call.task_id, call.tool_id.split(".", 1)[1], r["data"])
        return ToolResult(r["data"], r["result_ref"], tuple(r["evidence_refs"]), r.get("effect_ref"))

    def _read_result(self, task_id, result_ref):
        self._task(task_id)
        self._authorized()
        checked_ref(result_ref, self.scope)
        item = self._vault.get(task_id, "result." + result_ref["entity"]["id"])
        require(item is not None and item["ref"] == result_ref, "research.result_unavailable")
        for reader in item["reads"]:
            if reader["mode"] == "metadata":
                self._session.get_metadata(reader["ref"])
            else:
                self._session.read(reader["ref"])
        if item.get("feedback_tool") in FEEDBACK_TOOLS:
            self._feedback.recheck(task_id, item["feedback_tool"], item["data"])
        return item

    def model_summary(self, task_id, result_ref):
        return self._read_result(task_id, result_ref)["data"]

    def model_material(self, task_id, result_ref):
        item = self._read_result(task_id, result_ref)
        return item["material"] if self._material else None

    def _stage(self, call, d, slot, rule, rec):
        cr = to_version_ref(rec)
        self._vault.put(call.task_id, f"stage.{slot}", rec)
        return self._receipt(call, d, {"slot": slot, "staged": True}, refs=(cr,), effect=cr)

    def readback(self, call):
        self._valid_call(call)
        self._authorized()
        with self._vault.txn():
            if call.tool_id.split(".", 1)[1] in FEEDBACK_TOOLS:
                call.reauthorize()
            old = self._prior(call)
            if old is not None:
                return old
            if call.tool_id != self.owner + ".stage":
                return None
            # K01 may have committed before a crash at the local receipt boundary.
            # Only read this exact operation; an unknown/refusal is never a retry.
            try:
                rec = self._session.operation(call.operation_id)
            except KnowledgeError as exc:
                if exc.code == "knowledge.not_found":
                    return None
                raise
            if rec is None:
                return None
            slot = call.typed_args["data"]["slot"]
            rule = self._draft(call.task_id, slot)
            staged = self._session.read_candidate(rec)
            require(staged["content"] == rule and self._dependencies_match(staged)
                    and self._controls in staged["evidence"], "research.receipt_conflict")
            return self._stage(call, self._tool[call.tool_id], slot, rule, rec)

    def execute(self, call):
        d = self._valid_call(call)
        up, p, cat = self._authorized()
        task, args, tool = call.task_id, call.typed_args["data"], call.tool_id.split(".", 1)[1]
        with self._vault.txn():
            call.reauthorize()
            old = self._prior(call)
            if old is not None:
                return old
            extra = inspect_tool(self, call, d, up, p, cat, args, tool)
            if extra is not None:
                return extra
            if tool in FEEDBACK_TOOLS:
                try:
                    effect, material = None, None
                    if tool == "report_feedback":
                        data, refs, effect = self._feedback.report(call, authorized=self._material, prefix=self.task_inputs)
                    elif tool == "list_open_feedback":
                        data, refs = self._feedback.list_open(task, args)
                    else:
                        data, material, refs = self._feedback.get(task, args["feedback_slot"])
                    result = self._receipt(call, d, data, refs=refs, effect=effect, material=material)
                    call.reauthorize()
                    return result
                except FeedbackError:
                    raise NoEffect("research.feedback_rejected") from None
            if tool == "inspect":
                return self._receipt(call, d, {"observations": len(self._training),
                    "fields": len(up["captures" if self.owner == "normalization" else "fields"])},
                    refs=(to_version_ref(self._upref, published=True),),
                    material=_inspection_material(self.owner,up,cat,self._training))
            if tool == "catalog":
                deficits = gaps(self.owner, up, cat)
                return self._receipt(call, d, {"entries": len(self._catrefs) if self._multi else len(cat), "deficits": len(deficits)},
                    refs=tuple(to_version_ref(r, published=True) for r in self._catrefs),
                    material={"contracts": cat, "upstream_gaps": deficits, "gap_scope":"pinned_interface",
                              "does_not_assess_sample_values":True})
            if tool == "search":
                kind = args["kind"]
                focus = args.get("focus", "all")
                term = {"all": "", "target": self.rule_id, "upstream": self._upref["id"],
                        "catalog": " ".join(r["id"] for r in self._catrefs)}[focus]
                member = "hits." + kind + "." + focus
                snapshot = self._vault.get(task, member)
                if snapshot is None:
                    page = KnowledgeSearch(self._session).keyword(term, domain=self.owner, kind=kind,
                                                                  top_k=8, scan_limit=64)
                    snapshot = {"hits": [{"ref": h.ref, "title": h.title, "tags": list(h.tags)}
                                         for h in page.hits], "complete": page.all_visible_matches_returned, "through": page.through}
                    self._vault.put(task, member, snapshot)
                for hit in snapshot["hits"]:
                    self._session.get_metadata(hit["ref"])
                refs = [h["ref"] for h in snapshot["hits"]]
                return self._receipt(call, d, {"count": len(refs), "complete": snapshot["complete"]},
                    material={"hits": [({"slot": i, **h} if h["ref"] in self._model_refs else
                                        {"slot": i, "disclosed": False})
                                       for i, h in enumerate(snapshot["hits"])],
                              "search_scope":"owner_catalog_kind","pinned_contract_kinds":sorted({r["kind"] for r in self._catrefs}),
                              "does_not_assess_sample_values":True},
                    refs=[to_version_ref(r, published=True) for r in refs],
                    reads=[{"mode": "metadata", "ref": r} for r in refs])
            if tool == "read_hit":
                snap = self._vault.get(task, "hits." + args["kind"] + "." + args.get("focus", "all"))
                if not snap or args["hit"] >= len(snap["hits"]):
                    return self._receipt(call, d, {"found": False})
                pin = snap["hits"][args["hit"]]["ref"]
                item = self._session.read(pin)
                return self._receipt(call, d, {"found": True}, refs=(to_version_ref(pin, published=True),),
                    material={"ref": pin, "content": item["content"]} if pin in self._model_refs else None,
                    reads=[{"mode": "content", "ref": pin}])
            if tool == "propose_requirement":
                slot=args["slot"]
                binding=self._vault.get(task,f"neighbor.binding.{slot}")
                if binding is None or binding["step"]!=call.step_id:raise NoEffect("research.proposal_unbound")
                caps=binding["requested"]
                if neighbor_deficits(self.owner,caps,up)!=caps:raise NoEffect("research.no_gap")
                doc={"scope":self.scope,"task_id":task,"requester":self.owner,"target":DOMAINS[self.owner],
                     "baseline_ref":self._upref,"requested":caps,"evidence_refs":[self.task_inputs[-1]]}
                proposal=_fref(self.scope,"requirement_proposal",doc);member=f"neighbor.proposal.{slot}"
                prior=self._vault.get(task,member)
                if self._vault.get(task,f"neighbor.withdrawn.{slot}") or (prior is not None and prior!={"ref":proposal,"doc":doc}):
                    raise NoEffect("research.slot_taken")
                self._vault.put(task,member,{"ref":proposal,"doc":doc})
                return self._receipt(call,d,{"slot":slot,"proposed":True,"count":len(caps)},
                    refs=(proposal,self.task_inputs[-1]),effect=proposal)
            if tool == "withdraw_requirement":
                slot=args["slot"];prior=self._vault.get(task,f"neighbor.proposal.{slot}")
                if prior is None:raise NoEffect("research.proposal_unbound")
                withdrawal=_fref(self.scope,"requirement_withdrawal",prior)
                self._vault.put(task,f"neighbor.withdrawn.{slot}",withdrawal)
                return self._receipt(call,d,{"slot":slot,"cancelled":True},refs=(prior["ref"],withdrawal),effect=withdrawal)
            if tool == "gap":
                missing = gaps(self.owner, up, cat)
                if args["index"] >= len(missing):
                    raise NoEffect("research.no_gap")
                spec = missing[args["index"]]
                criterion = _fref(self.scope, "criterion", {"target": self.goal_criteria, "capability": spec})
                request = {"requester_domain": self.owner, "target_domain": DOMAINS[self.owner],
                           "capability_kind": spec["kind"], "criterion_ref": criterion,
                           "upstream_ref": self.task_inputs[0], "evidence_ref": self.task_inputs[-1]}
                call.reauthorize()
                prior = self._vault.get(task, "request." + criterion["content_digest"])
                requested = self._gap_sink is not None
                if prior is not None:
                    requested = prior["requested"]
                    effect = prior["effect"]
                elif self._gap_sink is None:
                    # Local typed feedback only, no fabricated F02 requirement or activation.
                    effect = _fref(self.scope, "feedback", request)
                else:
                    effect = checked_ref(self._gap_sink(call, deepcopy(request)), self.scope)
                    require(effect["entity"]["kind"] == "requirement", "research.requirement")
                self._vault.put(task, "request." + criterion["content_digest"],
                                {"request": request, "requested": requested, "effect": effect, "criterion": spec})
                return self._receipt(call, d, {"requested": requested},
                                     material={"capability": spec}, refs=(criterion, effect), effect=effect)
            slot = args["slot"]
            if tool in ("draft", "repair"):
                bound = self._vault.get(task, f"proposal.{slot}")
                if bound is None or bound["step"] != call.step_id:
                    raise NoEffect("research.proposal_unbound")
                if tool == "repair":
                    if args["base"] == slot:
                        raise NoEffect("research.same_slot")
                    self._draft(task, args["base"])
                if self._vault.get(task, f"draft.{slot}") is not None:
                    raise NoEffect("research.slot_taken")
                call.reauthorize()
                draft = {"rule": bound["rule"], "proposal_step": bound["step"], "slot": slot,
                         "base": args.get("base"), "inputs": self.task_inputs, "task": task}
                self._vault.put(task, f"draft.{slot}", draft)
                effect = _fref(self.scope, "draft", draft)
                return self._receipt(call, d, {"slot": slot, "drafted": True}, refs=(effect,), effect=effect)
            rule = self._draft(task, slot)
            native_candidate(self.owner, rule, self.rule_id, self.version, up, p)
            if tool == "preview":
                visible=catalog_visible_fields(self.owner,cat) if self._material else ()
                data,feedback,notes=_training_report(self.owner,rule,up,p,cat,self._training,visible_fields=visible,parser_components=self._parser_components)
                return self._receipt(call,d,data,material={"training_feedback":feedback,"candidate_diagnostics":notes})
            diagnostics = {} if tool == "test" and self._material else None
            fields = catalog_visible_fields(self.owner, cat) if diagnostics is not None else ()
            report = _report(self.owner, rule, up, p, cat, self._frozen,
                             diagnostics=diagnostics, visible_fields=fields, parser_components=self._parser_components)
            report_ref = _fref(self.scope, "validation_report",
                               {"report": report, "target": self.goal_criteria, "inputs": self.task_inputs})
            if tool == "test":
                self._vault.put(task, f"tested.{slot}", {"ref": report_ref, "report": report})
                # The same immutable frozen verdict/proof remains authoritative
                # for staging. Report actual teaching applicability separately;
                # a passed frozen suite never implies the present observation fits.
                train,feedback,_=_training_report(self.owner,rule,up,p,cat,self._training,visible_fields=fields,parser_components=self._parser_components)
                material={**(diagnostics or {}),"validation_scope":"frozen_controls",
                          "training_feedback":[{"sample":x["sample"],"accepted":x["accepted"],
                              "observation_assessment":x["observation_assessment"]} for x in feedback]}
                data={k:report[k] for k in ("passed","positive","negative","boundary","checks")}
                data.update(training_fit=train["training_fit"],training_accepted=train["accepted"],
                            training_rejected=train["rejected"],validation_scope="frozen_controls",blockers=train["blockers"])
                return self._receipt(call,d,data,material=material,refs=(report_ref,))
            if tool == "stage":
                tested = self._vault.get(task, f"tested.{slot}")
                if not report["passed"] or not tested or tested["ref"] != report_ref:
                    raise NoEffect("research.validation_failed")
                call.reauthorize()
                rec = self._session.stage(kind="rule", id=self.rule_id, version=self.version,
                    title=self.owner.title() + " research rule", description="Pinned rule with owner controls.",
                    tags=["research", self.owner], content=rule, dependencies=[self._upref, *self._catrefs],
                    evidence=[self._controls], operation_id=call.operation_id)
                return self._stage(call, d, slot, rule, rec)
            raise NoEffect("research.unregistered")

    def read_neighbor_proposal(self,task_id,proposal_ref):
        """Owner readback only; withdrawal prevents a new owner submission."""
        self._task(task_id);self._authorized();checked_ref(proposal_ref,self.scope)
        require(self._typed_requirements,"research.requirement_policy")
        with self._vault.txn():
            for slot in range(8):
                prior=self._vault.get(task_id,f"neighbor.proposal.{slot}")
                if prior and prior["ref"]==proposal_ref:
                    require(not self._vault.get(task_id,f"neighbor.withdrawn.{slot}") and
                        _fref(self.scope,"requirement_proposal",prior["doc"])==proposal_ref,"research.proposal_withdrawn")
                    return deepcopy(prior["doc"])
        raise DomainError("research.criterion_unavailable")

    def resolve_criterion(self, task_id, criterion_ref):
        """Out-of-band owner read: typed semantic deficit for an exact published feedback ref.

        A sink that needs the criterion *before* the local receipt is committed
        can resolve it against the same immutable upstream/capability pins.
        """
        self._task(task_id)
        checked_ref(criterion_ref, self.scope)
        up, _, cat = self._authorized()
        for item in gaps(self.owner, up, cat):
            if _fref(self.scope, "criterion", {"target": self.goal_criteria, "capability": item}) == criterion_ref:
                return deepcopy(item)
        raise DomainError("research.criterion_unavailable")

    def read_proof(self, task_id, report_ref):
        """Protected owner readback for the final F03 proof, not a model tool."""
        self._task(task_id)
        self._authorized()
        checked_ref(report_ref, self.scope)
        proof = self._vault.get(task_id, "proof." + report_ref["content_digest"])
        require(proof is not None and _fref(self.scope, "validation_report", proof) == report_ref,
                "research.proof_unavailable")
        return proof

    def candidate_for_slot(self, task_id, slot):
        self._task(task_id)
        require(type(slot) is int and 0 <= slot < 8, "research.slot")
        rec = self._vault.get(task_id, f"stage.{slot}")
        if rec is None:
            return None
        self._authorized()
        self._session.read_candidate(rec)
        return to_version_ref(rec)

    def staged_for(self, task_id):
        self._task(task_id)
        for slot in range(7, -1, -1):
            if self.candidate_for_slot(task_id, slot) is not None:
                return self._vault.get(task_id, f"stage.{slot}")
        return None

    @property
    def registry_ref(self):
        return self.staged_for(self._latest_task) if self._latest_task else None

    @property
    def candidate_ref(self):
        return to_version_ref(self.registry_ref) if self.registry_ref else None

    @property
    def candidate_rule(self):
        return self._session.read_candidate(self.registry_ref)["content"] if self.registry_ref else None

    def validate(self, task, candidate_ref):
        passed = False
        refs = (self.task_inputs[-1],)
        if self._bound(task):
            try:
                self._task(task["task_id"])
                up, p, cat = self._authorized()
                pin = self._session.resolve_version(candidate_ref)
                published = candidate_ref["entity"]["kind"] == "release"
                rec = self._session.read(pin) if published else self._session.read_candidate(pin)
                require(pin["id"] == self.rule_id and pin["version"] == self.version and
                        pin["domain"] == self.owner and pin["kind"] == "rule" and self._dependencies_match(rec),
                        "candidate.identity")
                if published:
                    require(self._session.head("rule", self.rule_id, domain=self.owner) == pin, "candidate.obsolete")
                else:
                    require(self._controls in rec["evidence"] and any(self._vault.get(
                        task["task_id"], f"stage.{i}") == pin for i in range(8)), "candidate.unbound")
                native_candidate(self.owner, rec["content"], self.rule_id, self.version, up, p)
                report = _report(self.owner, rec["content"], up, p, cat, self._frozen, parser_components=self._parser_components)
                proof = {"candidate": candidate_ref, "validator": self.descriptor.validator_ref,
                         "suite": self._controls, "inputs": self.task_inputs, "report": report}
                pin_report = _fref(self.scope, "validation_report", proof)
                with self._vault.txn():
                    self._vault.put(task["task_id"], "proof." + pin_report["content_digest"], proof)
                passed, refs = report["passed"], (pin_report,)
            except (DomainError, ContractError, KnowledgeError, KeyError, EngineError, TypeError):
                pass
        return Validation(passed, deepcopy(candidate_ref), deepcopy(self.descriptor.validator_ref), refs)


def document_plan(domain):
    """Offline deterministic scripted decisions for a synthetic multi-step F03 smoke ONLY."""
    prefix = domain.owner + "."
    def calls(*items):
        return Decision.tools(*(ToolCall(prefix + name, args) for name, args in items))
    def draft(ctx):
        rows = {r["tool_id"]: r for r in ctx.results}
        inspect = domain.model_material(ctx.task_id, rows[prefix + "inspect"]["result_ref"])
        catalog = domain.model_material(ctx.task_id, rows[prefix + "catalog"]["result_ref"])
        domain.bind_proposal(ctx.task_id, ctx.step_id, 0, document_rule(domain, inspect=inspect, catalog=catalog))
        return calls(("draft", {"slot": 0}))
    return [
        calls(("search", {"kind": "rule"}), ("search", {"kind": "dictionary"})),
        calls(("inspect", {}), ("catalog", {})),
        draft, calls(("preview", {"slot": 0})), calls(("test", {"slot": 0})), calls(("stage", {"slot": 0})),
        lambda ctx: Decision.finish(domain.candidate_for_slot(ctx.task_id, 0)),
    ]
