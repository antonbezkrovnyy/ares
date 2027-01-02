"""K03 protected Parser research tools for the F03 kernel. No release or activation port.

Only the trusted composition root owns this object and its local SQLite journal.
A model gets the registered tools, not Python methods, SQL, files, or credentials.
"""
from __future__ import annotations

import copy
import json
import math
import os
import sqlite3
import stat
import struct
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from threading import RLock
from typing import Callable
from uuid import UUID

from .contracts import canonical_json, content_digest, digest_bytes, validate_contract
from .domains.rules import ref as native_ref, token, version as valid_version
from .engine_types import (DomainDescriptor, Invocation, NoEffect, Schema, ToolDescriptor,
                           ToolResult, Validation)
from .knowledge_registry import KnowledgeError, to_version_ref
from .knowledge_search import EmbeddingPin, KnowledgeSearch, SQLiteVectors, SearchError
from .research_feedback import FEEDBACK_TOOLS, FeedbackError, FeedbackJournal, descriptors as feedback_descriptors
from .tool_rejection import rejection_reason
from .parser_searxng import PublicSearch, SearchPolicyError
from .parser_inspection import (NAMES as INSPECTION_TOOLS, inspection_specs, inspection_preconditions,
                                inspection_dispatch, recheck_inspection_observation, record_evaluation,
                                evaluation_fields, evaluation_observations)
from .parser_controls import (CATEGORIES, MAX_CONTROLS, OUTCOMES, ParserResearchError, check_rule,
                              ensure, evaluate_parser, freeze_controls, probe_format, record_bytes, run_parser)


def _ref(scope, kind, value):
    digest = content_digest(value)
    return {"entity": {"scope": copy.deepcopy(scope), "kind": kind, "id": str(UUID(hex=digest[:32], version=4))},
            "revision": 1, "content_digest": digest}


def _obj(id_, props, *, optional=()):
    return Schema("parser." + id_, "1.0.0", {"type": "object", "properties": props,
                  "required": [k for k in props if k not in optional], "additionalProperties": False})


def _enum(*values):
    return {"type": "string", "enum": list(values)}


def _int(maximum):
    return {"type": "integer", "minimum": 0, "maximum": maximum}


_SLOT, _BOOL = _int(7), {"type": "boolean"}
_TARGET = _enum("catalog", "draft")
_REASON = _enum("missing_sample", "ambiguous", "capture_gap", "unsupported_codec")
_PROBE = _enum("ordered-kv", "json-object", "literal-template", "unsupported", "unavailable", "over_budget")
_CODEC = _enum("ordered-kv", "json-object", "literal-template")
_SLOTS = {"type": "array", "items": _SLOT, "maxItems": 8, "uniqueItems": True}
_TARGET_SLOT = {"target": _TARGET, "slot": _SLOT}
_ERRORS = (ParserResearchError, KnowledgeError, SearchError, FeedbackError)


@dataclass(frozen=True)
class FrozenParserQuery:
    """Trusted, preprovisioned offline K02 query. Neither text nor coordinates are tool arguments."""
    query: str
    pin: EmbeddingPin
    vector: tuple[float, ...]
    cache: SQLiteVectors


@dataclass(frozen=True)
class DeferredParserQuery:
    """Trusted K08 readback-only port; resolve a settled vector for this exact task + pin.

    The composition root creates the pin before task admission and supplies a
    callback that checks the current authenticated task, grant, route and pin.
    No encode, dispatch, retry, or another task's vector is allowed by this port.
    """
    query: str
    pin: EmbeddingPin
    cache: SQLiteVectors
    readback: Callable[[str, EmbeddingPin], tuple[float, ...] | None]
    catalog_digest: str | None = None


def _descriptor(scope, semantic=False, web_topics=()):
    tools = []
    # These are domain permissions, not model-selectable roles/resources.
    for name, effect, permissions, args, out in (
        ("search", "read", ("parser.catalog",), {"mode": _enum("source", "metadata", *(("semantic",) if semantic else ()))},
         {"slots": _SLOTS, "scan_complete": _BOOL}),
        ("get", "read", ("parser.catalog",), {"slot": _SLOT}, {"slot": _SLOT, "published": _BOOL}),
        ("read", "read", ("parser.catalog",), {"slot": _SLOT},
         {"slot": _SLOT, "codec": _CODEC, "captures": _int(32)}),
        ("probe", "read", ("parser.observe",), {"sample": _int(15)},
         {"format": _PROBE, "fields": _int(32), "bytes": _int(8192)}),
        ("run", "validate", ("parser.observe",), {**_TARGET_SLOT, "sample": _int(15)},
         {"outcome": _enum(*OUTCOMES), "matched": _int(32), "captures": _int(32), "residual_bytes": _int(8192)}),
        ("evaluate", "validate", ("parser.observe",), _TARGET_SLOT,
         {"passed": _BOOL, "positive": _BOOL, "negative": _BOOL, "boundary": _BOOL,
          "failed": _int(MAX_CONTROLS), **evaluation_fields()}),
        ("draft", "draft_mutation", ("parser.draft",), {"slot": _SLOT}, {"slot": _SLOT, "repaired": _BOOL}),
        ("repair", "draft_mutation", ("parser.draft",), {"slot": _SLOT, "base": _SLOT},
         {"slot": _SLOT, "repaired": _BOOL}),
        ("feedback", "draft_mutation", ("parser.feedback",), {"reason": _REASON},
         {"reason": _REASON, "kind": _enum("evidence_request", "ambiguity", "capture_review", "format_review")}),
        *inspection_specs(),
    ):
        tool_id = "parser." + name
        inputs = _obj(name + ".input", args, optional=("base",) if name == "repair" else ())
        outputs = _obj(name + ".output", out)
        spec = {"id": tool_id, "version": "1.0.0", "effect": effect, "input": inputs.body,
                "output": outputs.body, "permissions": list(permissions)}
        tools.append(ToolDescriptor(tool_id, "1.0.0", "parser", effect, ("owner", "worker", "domain"), permissions,
                                    "local", "readback", _ref(scope, "tool", spec), inputs, outputs))
    if web_topics:
        name = "parser.web_search"
        permissions = ("parser.web_reference",)
        inputs = _obj("web_search.input", {"topic": _enum(*web_topics)})
        outputs = _obj("web_search.output", {"topic": _enum(*web_topics),
                       "status": _enum("results", "empty", "unavailable"), "result_count": _int(10)})
        spec = {"id": name, "version": "1.0.0", "effect": "read", "input": inputs.body,
                "output": outputs.body, "permissions": list(permissions)}
        tools.append(ToolDescriptor(name, "1.0.0", "parser", "read", ("owner", "worker", "domain"),
                                    permissions, "local", "readback", _ref(scope, "tool", spec), inputs, outputs))
    tools.extend(feedback_descriptors("parser", scope))
    instruction = {"profile": "parser.research.v1", "criterion": "independent_frozen_capture_and_residual",
                   "method": "search is a hint; inspect, execute, compare and repair; never publish"}
    return DomainDescriptor("parser", "1.0.0", _ref(scope, "descriptor", [t.definition_ref for t in tools]),
                            _ref(scope, "instruction", instruction), _ref(scope, "validator", {"id": "parser.exact.v1"}),
                            ("research_parser",), tuple(tools))


class ParserResearchDomain:
    """Task-bound access to a fixed observation suite, peer set and catalog watermark.

    Reopen with the same store path and pinned inputs after restart. Frozen controls
    are supplied by the owner, NOT generated from the model, its rule or run output.
    """

    def __init__(self, scope, *, source, rule_id, training, controls, catalog=None, competing_rules=(),
                 version="1.0.0", capture_schema="1.0.0", store_path=":memory:", search_tags=(),
                 catalog_snapshot=None, synthetic_authorized=False, model_catalog_refs=(), owner_contract=None,
                 semantic_query: FrozenParserQuery | DeferredParserQuery | None = None, live_raw_source=None,
                 web_search: PublicSearch | None = None):
        self.scope = validate_contract("Scope", scope)
        ensure(token(source) and token(rule_id) and valid_version(version) and valid_version(capture_schema)
               and type(synthetic_authorized) is bool, "parser.binding_invalid")
        ensure(isinstance(training, (list, tuple)) and len(training) <= 16, "parser.training_invalid")
        for raw in training:
            record_bytes(raw)
        ensure(isinstance(competing_rules, (tuple, list)) and len(competing_rules) <= 31, "parser.peer_limit")
        ensure(catalog is None or catalog.scope == self.scope, "parser.scope_denied")
        ensure(isinstance(search_tags, (list, tuple)) and len(search_tags) <= 16
               and all(token(t) and len(t) <= 64 for t in search_tags), "parser.search_invalid")
        ensure(isinstance(model_catalog_refs, (list, tuple)) and len(model_catalog_refs) <= 32
               and all(isinstance(r, dict) and r.get("scope") == self.scope and r.get("domain") == "parser"
                       and r.get("kind") == "rule" for r in model_catalog_refs), "parser.binding_invalid")
        ensure(owner_contract is None or type(owner_contract) is dict and len(canonical_json(owner_contract)) <= 4096,
               "parser.contract_invalid")
        self._source, self._rule_id, self._version, self._capture_schema = source, rule_id, version, capture_schema
        self._training, self._controls = tuple(training), freeze_controls(controls)
        training_digests = {digest_bytes(record_bytes(raw)) for raw in self._training}
        ensure(not any(digest_bytes(record_bytes(row["raw"])) in training_digests for row in self._controls),
               "parser.training_control_overlap")
        self._peers = tuple(check_rule(p) for p in competing_rules)
        from .live_raw_contract import check_source
        self._live_raw_source=None if live_raw_source is None else check_source(live_raw_source,material=True)
        ensure(self._live_raw_source is None or (synthetic_authorized is False and str(store_path)==":memory:" and self._live_raw_source["scope"]==self.scope and self._live_raw_source["source"]==source and not model_catalog_refs and (catalog is None or isinstance(semantic_query,DeferredParserQuery))),"parser.binding_invalid")
        self._allow_synthetic, self._export = synthetic_authorized, copy.deepcopy(tuple(model_catalog_refs))
        self._allow_material=synthetic_authorized or self._live_raw_source is not None
        self._contract = copy.deepcopy(owner_contract or {})
        self._catalog = catalog
        self._search = None if catalog is None else KnowledgeSearch(catalog)
        self._tags = tuple(search_tags)
        self._semantic = None
        query_identity = None
        if semantic_query is not None:
            q = semantic_query
            ensure(isinstance(q, (FrozenParserQuery, DeferredParserQuery)) and catalog is not None and
                   isinstance(q.pin, EmbeddingPin), "parser.semantic_query_invalid")
            self._search = KnowledgeSearch(catalog, vectors=q.cache, profile=q.pin.profile)  # no encoder
            ensure(q.pin == self._search.query_pin(q.query), "parser.semantic_query_invalid")
            self._semantic = q
            if isinstance(q, FrozenParserQuery):
                ensure(type(q.vector) is tuple and len(q.vector) == q.pin.profile.dimensions
                       and all(type(x) is float and math.isfinite(x) for x in q.vector) and any(q.vector),
                       "parser.semantic_query_invalid")
                query_identity = {"pin": asdict(q.pin), "vector_digest": digest_bytes(struct.pack(f"<{len(q.vector)}d", *q.vector))}
            else:
                ensure(callable(q.readback), "parser.semantic_query_invalid")
                # Admission comes after the task is created. Pin the readback
                # intent now, not a guessed vector or an externally chosen call.
                query_identity = {"pin": asdict(q.pin), "mode": "settled_task_readback"}
                if q.catalog_digest is not None:
                    ensure(type(q.catalog_digest) is str and len(q.catalog_digest)==64 and all(c in "0123456789abcdef" for c in q.catalog_digest),"parser.semantic_query_invalid")
                    query_identity["catalog_digest"]=q.catalog_digest
        latest = 0 if catalog is None else catalog.snapshot()
        self._through = latest if catalog_snapshot is None else catalog_snapshot
        ensure(type(self._through) is int and 0 <= self._through <= latest, "parser.catalog_snapshot")
        ensure(web_search is None or type(web_search) is PublicSearch, "parser.binding_invalid")
        self._web_search = web_search
        self.descriptor = _descriptor(self.scope, self._semantic is not None,
                                      () if web_search is None else web_search.topics)
        self._tools = {t.tool_id: t for t in self.descriptor.tools}
        inputs = [("parser_case", {"source": source, "rule_id": rule_id, "version": version,
                                   "capture_schema": capture_schema, "training": list(training),
                                   "owner_contract": self._contract, "synthetic_authorized": synthetic_authorized,
                                   "model_catalog_refs": list(self._export)}),
                  ("example_suite", self._controls),
                  ("parser_peer_set", list(self._peers)),
                  ("catalog_snapshot", {"through": self._through, "tags": list(self._tags), "configured": catalog is not None,
                                        "semantic": query_identity})]
        if self._live_raw_source is not None:inputs[0][1]["live_raw_source_digest"]=content_digest(self._live_raw_source)
        if web_search is not None:
            inputs.append(("public_documentation_search", web_search.pin))
        self._inputs = [_ref(self.scope, kind, body) for kind, body in inputs]
        self._ns = content_digest(self._inputs)
        self._lock = RLock()
        if str(store_path) != ":memory:":
            fd = os.open(store_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                info = os.fstat(fd)
                ensure(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                       (os.name == "nt" or info.st_uid == os.getuid() and not (info.st_mode & 0o077)),
                       "parser.private_store_required")
            finally:
                os.close(fd)
        self._db = sqlite3.connect(store_path, check_same_thread=False, timeout=5, isolation_level=None)
        if self._live_raw_source is not None:self._db.execute("PRAGMA temp_store=MEMORY")
        self._db.execute("""CREATE TABLE IF NOT EXISTS k03_private_v1 (
            ns TEXT NOT NULL, task TEXT NOT NULL, lane TEXT NOT NULL, addr TEXT NOT NULL, val BLOB NOT NULL,
            PRIMARY KEY(ns,task,lane,addr))""")
        self._feedback = FeedbackJournal(self._db, self.scope, "parser", self._ns, self.task_inputs,
                                         read_result=self.model_summary)

    def close(self):
        with self._lock:
            self._db.close()

    @property
    def task_inputs(self):
        return copy.deepcopy(self._inputs)

    @property
    def goal_criteria(self):
        return {"criterion": "exact_parser_captures_and_full_consumption", "owner": "parser"}

    @property
    def tool_permissions(self):
        return {p for t in self.descriptor.tools for p in (*t.permissions, "tool." + t.effect_class)}

    @property
    def catalog_snapshot(self):
        return self._through

    def _bound(self, task):
        return (task.get("scope") == self.scope and task.get("kind") == "research_parser"
                and task.get("owner_domain") == "parser" and task.get("input_refs") == self._inputs
                and not task.get("baseline_refs") and task.get("goal_criteria") == self.goal_criteria)

    @contextmanager
    def _transaction(self):
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self._db.commit()
            except BaseException:
                self._db.rollback()
                raise

    def _get(self, task, lane, addr, *, optional=False):
        row = self._db.execute("SELECT val FROM k03_private_v1 WHERE ns=? AND task=? AND lane=? AND addr=?",
                               (self._ns, task, lane, str(addr))).fetchone()
        ensure(row is not None or optional, "parser.slot_unbound")
        return None if row is None else json.loads(row[0])

    def _put(self, task, lane, addr, val):
        value = canonical_json(val)
        prior = self._get(task, lane, addr, optional=True)
        ensure(prior is None or canonical_json(prior) == value, "parser.immutable_conflict")
        if prior is None:
            self._db.execute("INSERT INTO k03_private_v1 VALUES(?,?,?,?,?)", (self._ns, task, lane, str(addr), value))

    def proposal_context(self, task_id):
        validate_contract("ID", task_id)
        return {"rule_id": self._rule_id, "source": self._source, "version": self._version,
                "capture_schema": self._capture_schema, "upstream": None}

    def bind_proposal(self, task_id, step_id, slot, rule):
        """Trusted settled-provider handoff ONLY. A tool call cannot supply raw authoring material."""
        validate_contract("ID", task_id)
        validate_contract("ID", step_id)
        ensure(type(slot) is int and 0 <= slot < 8, "parser.slot_invalid")
        rule = check_rule(rule)
        ensure((rule["id"], rule["source"], rule["version"], rule["capture_schema"])
               == (self._rule_id, self._source, self._version, self._capture_schema), "parser.wrong_identity")
        payload = {"task": task_id, "step": step_id, "slot": slot, "rule": rule}
        with self._transaction():
            self._put(task_id, "proposal", slot, payload)
        return _ref(self.scope, "parser_proposal", payload)

    def bind_feedback(self, task_id, step_id, slot, feedback):
        """Trusted settled K05 authoring handoff, separately synthetic-only."""
        with self._transaction():
            return self._feedback.bind(task_id, step_id, slot, feedback, authorized=self._allow_material,
                                       corpora=(self._training, self._controls))

    def read_feedback(self, task, slot, *, authorize, exact_ref=None):
        """Private owner inventory item, never an F03/model callable."""
        ensure(self._bound(task), "parser.scope_denied")
        with self._lock:
            return self._feedback.read_owner(task["task_id"], slot, authorize, exact_ref=exact_ref)

    def review_feedback(self, task, slot, **authority):
        ensure(self._bound(task), "parser.scope_denied")
        with self._transaction():
            return self._feedback.review(task["task_id"], slot, **authority)

    def _alias(self, task_id, slot, target):
        entry = self._get(task_id, target, slot)
        if target == "draft":
            return entry["ref"]
        self._catalog_meta(entry)
        return to_version_ref(entry, published=True)

    def candidate_for_slot(self, task_id, slot, *, target="draft"):
        ensure(target in ("catalog", "draft") and type(slot) is int and 0 <= slot < 8, "parser.slot_invalid")
        with self._lock:
            return self._alias(task_id, slot, target) if self._get(task_id, target, slot, optional=True) else None

    def _catalog_meta(self, entry):
        ensure(self._catalog is not None and entry["scope"] == self.scope and entry["kind"] == "rule"
               and entry["domain"] == "parser", "parser.scope_denied")
        hit = self._search.exact(entry)
        ensure(hit.ref == entry, "parser.catalog_mismatch")
        return hit

    def _rule(self, task_id, target, slot):
        entry = self._get(task_id, target, slot)
        if target == "draft":
            ensure(entry["ref"] == _ref(self.scope, "candidate", entry["artifact"]), "parser.integrity")
            return entry["ref"], entry["artifact"]["rule"]
        return self._read_catalog_rule(entry)

    def _read_catalog_rule(self, entry):
        # K01 remains the content authority; a discovery snapshot is not a grant.
        self._catalog_meta(entry)
        record = self._catalog.read(entry)
        ensure(record["ref"] == entry and type(record["ordinal"]) is int and
               0 < record["ordinal"] <= self._through, "parser.catalog_mismatch")
        ensure(not record["dependencies"], "parser.unsupported_dependencies")
        rule = check_rule(record["content"])
        ensure(rule["id"] == entry["id"] and rule["version"] == entry["version"] and rule["source"] == self._source,
               "parser.wrong_identity")
        return to_version_ref(entry, published=True), rule

    def rule_for_candidate(self, task_id, candidate_ref):
        """Local owner handoff. Only exact task-owned candidates or discovered published refs."""
        with self._lock:
            exact = self._get(task_id, "existing", "exact", optional=True)
            if exact and to_version_ref(exact, published=True) == candidate_ref:
                return copy.deepcopy(self._read_catalog_rule(exact)[1])
            for target in ("draft", "catalog"):
                for i in range(8):
                    if self.candidate_for_slot(task_id, i, target=target) == candidate_ref:
                        return copy.deepcopy(self._rule(task_id, target, i)[1])
        raise ParserResearchError("parser.candidate_unavailable")

    def preconditions(self, task, tool_id, typed_args):
        ensure(self._bound(task), "parser.scope_denied")
        if tool_id in INSPECTION_TOOLS:
            return inspection_preconditions(self, task, tool_id, typed_args["data"])
        task_id, args, basis = task["task_id"], typed_args["data"], []
        with self._lock:
            if tool_id == "parser.report_feedback":
                basis.extend(self._feedback.preconditions(task_id, args))
            elif tool_id in ("parser.draft", "parser.repair"):
                p = self._get(task_id, "proposal", args["slot"], optional=True)
                if p is not None:
                    basis.append(_ref(self.scope, "parser_proposal", p))
                if tool_id == "parser.repair":
                    r = self.candidate_for_slot(task_id, args.get("base", args["slot"] - 1)) if args["slot"] or "base" in args else None
                    if r:
                        basis.append(r)
            elif tool_id in ("parser.get", "parser.read", "parser.run", "parser.evaluate"):
                r = self.candidate_for_slot(task_id, args["slot"], target=args.get("target", "catalog"))
                if r:
                    basis.append(r)
        return tuple(basis)

    def _training_matches(self, rule):
        # Shortcut must also solve the actual observed input(s), not merely pass
        # unrelated controlled examples. No claims about all future source data.
        for raw in self._training:
            result = run_parser(rule, raw, source=self._source, competing_rules=self._peers)
            if result["outcome"] != "unique_match" or result.get("parser") != native_ref(rule):
                return False
        return bool(self._training)

    def find_existing(self, task):
        ensure(self._bound(task), "parser.scope_denied")
        if self._catalog is None:
            return None
        tid = validate_contract("ID", task["task_id"])
        # Exact intended identity; never choose the highest score, a latest
        # substitute or a later publication outside this task's pinned watermark.
        try:
            meta = self._catalog.find("rule", self._rule_id, domain="parser", version=self._version)
            if meta is None or meta["ordinal"] > self._through:
                return None
            candidate, rule = self._read_catalog_rule(meta["ref"])
            if rule["capture_schema"] != self._capture_schema or not self._training_matches(rule):
                return None
            if not evaluate_parser(rule, self._controls, competing_rules=self._peers)["passed"]:
                return None
        except _ERRORS:
            # Visibility, applicability or resource limitations never prove reuse.
            # Ordinary research still requires its own policy and gates.
            return None
        with self._transaction():
            # Private ref binding, not a publication or mutation of catalog state.
            self._put(tid, "existing", "exact", meta["ref"])
        return candidate

    def _semantic_vector(self, task_id, *, bind=False):
        q = self._semantic
        ensure(q is not None, "parser.semantic_query_invalid")
        if isinstance(q, FrozenParserQuery):
            return q.vector
        # Only the task and pin fixed by F03 are accepted. This trusted readback
        # port cannot be selected/rebound by model input or used as an encoder.
        try:
            raw = q.readback(task_id, q.pin)
            ensure(type(raw) in (tuple, list) and len(raw) == q.pin.profile.dimensions
                   and all(type(x) in (int, float) for x in raw), "parser.semantic_vector_unavailable")
            vec = tuple(map(float, raw))
            ensure(all(math.isfinite(x) for x in vec) and any(vec), "parser.semantic_vector_unavailable")
            digest = {"digest": digest_bytes(struct.pack(f"<{len(vec)}d", *vec))}
        except Exception:
            raise ParserResearchError("parser.semantic_vector_unavailable") from None
        prior = self._get(task_id, "embedding_receipt", "query", optional=True)
        ensure(prior == digest or (prior is None and bind), "parser.semantic_vector_changed")
        if prior is None:
            self._put(task_id, "embedding_receipt", "query", digest)
        return vec

    def _recheck_semantic(self, task_id, tool, args):
        if tool == "parser.web_search":
            self._web_search.recheck()
        if tool == "parser.search" and args.get("mode") == "semantic" and isinstance(self._semantic, DeferredParserQuery):
            self._semantic_vector(task_id)

    def _dispatch(self, call):
        if call.tool_id in INSPECTION_TOOLS:
            return inspection_dispatch(self, call)
        tid, op = call.task_id, call.tool_id.removeprefix("parser.")
        args = call.typed_args["data"]
        evidence, signal, material, effect = [], None, None, None
        if op == "web_search":
            ensure(self._web_search is not None, "parser.tool_invalid")
            data, material = self._web_search.search(args["topic"])
        elif op == "search":
            found, complete = (), True
            mode = args["mode"]
            # Separate, immutable result ranges. Different queries may rank the same
            # ref; running another search must not silently redirect an old slot.
            offset, limit = {"source": (0, 4), "metadata": (4, 2), "semantic": (6, 2)}[mode]
            if self._search is not None:
                opts = dict(kind="rule", domain="parser", tags=self._tags, top_k=limit, scan_limit=64, through=self._through)
                if mode == "semantic":
                    q = self._semantic
                    ensure(q is not None, "parser.semantic_query_invalid")
                    page = self._search.semantic_by_vector(q.query, q.pin, self._semantic_vector(tid, bind=True), **opts)
                else:
                    page = self._search.keyword(self._source if mode == "source" else "", **opts)
                found, complete = page.hits, page.all_visible_matches_returned
            slots = []
            for i, hit in enumerate(found):
                ensure(hit.ref["domain"] == "parser" and hit.ref["kind"] == "rule" and hit.ref["scope"] == self.scope,
                       "parser.scope_denied")
                slot = offset + i
                self._put(tid, "catalog", slot, hit.ref)
                slots.append(slot)
                evidence.append(to_version_ref(hit.ref, published=True))
            data = {"slots": slots, "scan_complete": complete}
        elif op in ("get", "read"):
            s = args["slot"]
            entry = self._get(tid, "catalog", s)
            hit = self._catalog_meta(entry)
            binding = to_version_ref(entry, published=True)
            if op == "get":
                data = {"slot": s, "published": True}
            else:
                _, rule = self._rule(tid, "catalog", s)
                data = {"slot": s, "codec": rule["codec"], "captures": len(rule["captures"])}
            # Even a synthetic task is not a blanket export of same-tenant catalog bodies.
            if self._allow_synthetic and entry in self._export:
                material = {"title": hit.title, "tags": list(hit.tags)}
                if op == "read":
                    material["rule"] = rule
            evidence.append(binding)
        elif op == "report_feedback":
            data, refs, effect = self._feedback.report(call, authorized=self._allow_material)
            evidence.extend(refs)
        elif op == "list_open_feedback":
            data, refs = self._feedback.list_open(tid, args)
            evidence.extend(refs)
        elif op == "get_feedback":
            data, material, refs = self._feedback.get(tid, args["feedback_slot"])
            evidence.extend(refs)
        elif op == "probe":
            i = args["sample"]
            raw = self._training[i] if i < len(self._training) else None
            ensure(raw is not None or (not self._training and i == 0), "parser.sample_missing")
            data = probe_format(raw)
            if raw is not None and data["format"] != "over_budget":
                material = {"sample": raw, "owner_contract": self._contract}
            if data["format"] in ("unavailable", "unsupported", "over_budget"):
                signal = "unsupported_codec" if data["format"] != "unavailable" else "missing_sample"
        elif op in ("draft", "repair"):
            s = args["slot"]
            proposal = self._get(tid, "proposal", s)
            ensure(proposal["step"] == call.step_id and proposal["task"] == tid
                   and _ref(self.scope, "parser_proposal", proposal) in call.precondition_refs, "parser.stale_proposal")
            parent = None
            if op == "repair":
                b = args.get("base", s - 1)
                ensure(b != s and 0 <= b < 8, "parser.base_invalid")
                parent = self._get(tid, "draft", b)["ref"]
                ensure(parent in call.precondition_refs, "parser.stale_base")
            artifact = {"task_id": tid, "step_id": call.step_id, "slot": s, "rule": proposal["rule"],
                        "inputs": self.task_inputs, "parent": parent}
            effect = _ref(self.scope, "candidate", artifact)
            self._put(tid, "draft", s, {"ref": effect, "artifact": artifact})
            evidence.append(effect)
            data = {"slot": s, "repaired": op == "repair"}
        elif op in ("run", "evaluate"):
            candidate, rule = self._rule(tid, args["target"], args["slot"])
            ensure(candidate in call.precondition_refs, "parser.stale_candidate")
            if op == "run":
                i = args["sample"]
                ensure(i < len(self._training), "parser.sample_missing")
                observed = run_parser(rule, self._training[i], source=self._source, competing_rules=self._peers)
                data = {"outcome": observed["outcome"], "matched": len(observed["matched_parsers"]),
                        "captures": len(observed["captures"] or {}), "residual_bytes": len(observed["residual"].encode())}
                exportable = (args["target"] == "draft" or self._get(tid, "catalog", args["slot"]) in self._export)
                if exportable and observed.get("parser") == native_ref(rule):
                    material = {k: observed[k] for k in ("outcome", "captures", "residual", "diagnostics")}
                receipt = {"candidate": candidate, "sample": i, "inputs": self.task_inputs, "observed": observed}
                if data["outcome"] == "ambiguous_parser":
                    signal = "ambiguous"
            else:
                report = evaluate_parser(rule, self._controls, competing_rules=self._peers)
                data = {"passed": report["passed"], **report["checks"],
                        "failed": sum(not r["passed"] for r in report["rows"]),
                        **evaluation_observations(report)}
                # Never disclose the frozen rows, values, identifiers or answer key to the model.
                faults = sorted({r["reason"] for r in report["rows"] if not r["passed"]})
                material = {"mismatches": faults}
                receipt = {"candidate": candidate, "inputs": self.task_inputs,
                           "validator": self.descriptor.validator_ref, "report": report}
                if any(r["outcome"] == "ambiguous_parser" for r in report["rows"]):
                    signal = "ambiguous"
                elif "captures" in faults:
                    signal = "capture_gap"
            receipt_ref = _ref(self.scope, "parser_run" if op == "run" else "validation_report", receipt)
            self._put(tid, "evidence", receipt_ref["content_digest"], {"ref": receipt_ref, "value": receipt})
            if op == "evaluate":
                record_evaluation(self, tid, args, data, candidate, receipt_ref)
            evidence.extend((receipt_ref, candidate))
        else:
            ensure(op == "feedback", "parser.tool_invalid")
            reason = args["reason"]
            basis = self._get(tid, "signal", reason, optional=True)
            if reason == "missing_sample" and (not self._training or {r["category"] for r in self._controls} != set(CATEGORIES)):
                basis = self._inputs[1 if self._training and len(self._inputs)>1 else 0]
            ensure(basis is not None, "parser.unsupported_signal")
            kind = {"missing_sample": "evidence_request", "ambiguous": "ambiguity", "capture_gap": "capture_review",
                    "unsupported_codec": "format_review"}[reason]
            data = {"reason": reason, "kind": kind}
            signal_payload = {**data, "origin_task": tid, "owner": "parser", "evidence": basis,
                              "inputs": self.task_inputs, "status": "proposed"}
            effect = _ref(self.scope, "research_signal", signal_payload)
            self._put(tid, "evidence", effect["content_digest"], {"ref": effect, "value": signal_payload})
            evidence.append(effect)
        return data, evidence, material if self._allow_material else None, signal, effect

    def _call(self, call):
        ensure(call.scope == self.scope and list(call.input_refs) == self._inputs
               and call.tool_id in self._tools, "parser.scope_denied")
        tool = self._tools[call.tool_id]
        ensure(call.tool_ref == tool.definition_ref and tool.input.check(call.typed_args.get("data"),
               "tool.invalid_arguments") == call.typed_args, "parser.invalid_invocation")
        request = {"task": call.task_id, "step": call.step_id, "invocation": call.invocation_id,
                   "operation": call.operation_id, "tool": tool.definition_ref, "args": call.typed_args,
                   "basis": list(call.precondition_refs), "inputs": list(call.input_refs)}
        return tool, content_digest(request)

    @staticmethod
    def _result(record):
        return ToolResult(record["data"], record["result_ref"], tuple(record["evidence"]), record["effect"])

    def execute(self, call: Invocation) -> ToolResult:
        try:
            tool, request = self._call(call)
            with self._transaction():
                call.reauthorize()
                prior = self._get(call.task_id, "operation", call.operation_id, optional=True)
                if prior is not None:
                    ensure(prior["request"] == request, "parser.operation_conflict")
                    self._recheck_semantic(call.task_id, call.tool_id, call.typed_args["data"])
                    self._feedback.recheck(call.task_id, call.tool_id.split(".", 1)[1], prior["data"])
                    return self._result(prior)
                data, evidence, material, signal, effect = self._dispatch(call)
                typed = tool.output.check(data, "schema.invalid")
                result_ref = {"entity": {"scope": self.scope, "kind": "tool_result", "id": call.invocation_id},
                              "revision": 1, "content_digest": content_digest(typed)}
                rec = {"data": data, "tool": tool.tool_id, "request": request, "result_ref": result_ref,
                       "evidence": evidence, "effect": effect}
                self._put(call.task_id, "operation", call.operation_id, rec)
                self._put(call.task_id, "result", call.invocation_id,
                          {"record": rec, "material": material, "args": call.typed_args["data"]})
                self._feedback.observe(call, result_ref)
                if signal and self._get(call.task_id, "signal", signal, optional=True) is None:
                    self._put(call.task_id, "signal", signal, result_ref)
                # Recheck epoch/authority at the owner's commit boundary. The
                # transaction includes the effect AND the durable readback receipt.
                call.reauthorize()
                return self._result(copy.deepcopy(rec))
        except ParserResearchError as err:
            raise NoEffect(rejection_reason("parser", err.code)) from None
        except SearchPolicyError:
            raise NoEffect("tool.rejected") from None
        except _ERRORS:
            raise NoEffect("parser.rejected") from None

    def readback(self, call: Invocation):
        _, request = self._call(call)
        with self._lock:
            row = self._get(call.task_id, "operation", call.operation_id, optional=True)
            if row is None:
                return None  # absence of a receipt is not evidence that dispatch never happened
            ensure(row["request"] == request, "parser.operation_conflict")
            call.reauthorize()
            self._recheck_semantic(call.task_id, call.tool_id, call.typed_args["data"])
            self._feedback.recheck(call.task_id, call.tool_id.split(".", 1)[1], row["data"])
            return self._result(row)

    def _observed(self, task_id, result_ref):
        ensure(isinstance(result_ref, dict) and isinstance(result_ref.get("entity"), dict)
               and result_ref["entity"].get("kind") == "tool_result"
               and result_ref["entity"].get("scope") == self.scope, "parser.scope_denied")
        r = self._get(task_id, "result", result_ref["entity"].get("id"))
        rec = r["record"]
        typed = self._tools[rec["tool"]].output.check(rec["data"], "schema.invalid")
        ensure(rec["result_ref"] == result_ref and content_digest(typed) == result_ref.get("content_digest"),
               "parser.result_mismatch")
        # A cached research observation must not prolong a catalog grant.
        name, args = rec["tool"], r["args"]
        self._recheck_semantic(task_id, name, args)
        if name in INSPECTION_TOOLS:
            recheck_inspection_observation(self, task_id, name, args)
        elif name.split(".", 1)[1] in FEEDBACK_TOOLS:
            self._feedback.recheck(task_id, name.split(".", 1)[1], rec["data"])
        elif name == "parser.search":
            for slot in rec["data"]["slots"]:
                self._catalog_meta(self._get(task_id, "catalog", slot))
        elif name == "parser.get":
            self._catalog_meta(self._get(task_id, "catalog", args["slot"]))
        elif name == "parser.read" or args.get("target") == "catalog":
            self._rule(task_id, "catalog", args["slot"])
        return r

    def model_summary(self, task_id, result_ref):
        with self._lock:
            return self._observed(task_id, result_ref)["record"]["data"]

    def model_material(self, task_id, result_ref):
        """For an authorized synthetic gateway ONLY; not a general evidence resolver."""
        with self._lock:
            row = self._observed(task_id, result_ref)
            if not self._allow_material:
                return None
            if row["material"] is not None and row["record"]["tool"] in ("parser.get", "parser.read"):
                entry = self._get(task_id, "catalog", row["args"]["slot"])
                ensure(entry in self._export, "parser.scope_denied")
            return row["material"]

    def validate(self, task, candidate_ref) -> Validation:
        validator = copy.deepcopy(self.descriptor.validator_ref)
        if not self._bound(task):
            return Validation(False, candidate_ref, validator, ())
        try:
            rule = self.rule_for_candidate(task["task_id"], candidate_ref)
        except _ERRORS:
            return Validation(False, candidate_ref, validator, ())
        # A prior tool receipt or a model's finish request is NOT proof.
        report = evaluate_parser(rule, self._controls, competing_rules=self._peers)
        # Recheck the shortcut's additional observed-input criterion after F03
        # authorizes finish; a cached find_existing result is not owner proof.
        with self._lock:
            existing = self._get(task["task_id"], "existing", "exact", optional=True)
        shortcut = existing is not None and to_version_ref(existing, published=True) == candidate_ref
        if shortcut:
            report["observed_inputs_passed"] = self._training_matches(rule)
            report["passed"] = report["passed"] and report["observed_inputs_passed"]
        receipt = {"candidate": candidate_ref, "validator": validator, "inputs": self.task_inputs, "report": report}
        report_ref = _ref(self.scope, "validation_report", receipt)
        with self._transaction():
            self._put(task["task_id"], "evidence", report_ref["content_digest"], {"ref": report_ref, "value": receipt})
        return Validation(report["passed"], copy.deepcopy(candidate_ref), validator, (report_ref,))

    def evidence(self, task_id, exact_ref):
        """Owner-local lookup (may contain RAW); no model tool or public read method for it."""
        ensure(isinstance(exact_ref, dict) and isinstance(exact_ref.get("entity"), dict)
               and exact_ref["entity"].get("scope") == self.scope, "parser.scope_denied")
        with self._lock:
            row = self._get(task_id, "evidence", exact_ref.get("content_digest"))
        ensure(row["ref"] == exact_ref and content_digest(row["value"]) == exact_ref["content_digest"], "parser.result_mismatch")
        return row["value"]
