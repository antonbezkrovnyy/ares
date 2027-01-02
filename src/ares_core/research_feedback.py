"""K09: advisory model feedback, co-transactional with domain-owned tool receipts.

Model decisions use finite F03 selectors. A separately authorized, protected
K05 binding may carry two short sentences, never arbitrary tool arguments.
An advisory issue is neither a typed interdomain requirement nor owner proof.
"""
from __future__ import annotations

import re
import unicodedata
from copy import deepcopy
from dataclasses import asdict
from uuid import UUID

from .contracts import canonical_json, content_digest, load_json, validate_contract
from .engine_types import Schema, ToolDescriptor, checked_ref


class FeedbackError(ValueError):
    """Only stable error codes, not submitted text or local database details."""


def _need(ok, code="feedback.denied"):
    if not ok:
        raise FeedbackError(code)


def _json(value):
    return canonical_json(value).decode()


def _ref(scope, kind, value):
    digest = content_digest(value)
    return {"entity": {"scope": deepcopy(scope), "kind": kind, "id": str(UUID(hex=digest[:32], version=4))},
            "revision": 1, "content_digest": digest}


CATEGORIES = ("format", "capture", "normalization", "taxonomy", "knowledge", "evidence", "validation", "other",
              "tooling", "capability", "factory", "context")
PROBLEMS = ("unsupported_format", "ambiguous_match", "missing_field", "invalid_value", "incompatible_type",
            "unknown_semantics", "missing_knowledge", "controls_failed", "insufficient_evidence", "other_problem",
            "missing_tool", "overbroad_tool", "unclear_tool_contract", "missing_context", "missing_evidence",
            "unsupported_transform", "validation_loop")
REMEDIES = ("inspect_source", "supply_examples", "clarify_contract", "update_upstream", "add_knowledge",
            "rerun_controls", "review_rule", "owner_review")
EVIDENCE = ("task_inputs", "catalog", "observation", "validation", "draft")
STATUSES = ("open", "verified", "rejected", "resolved")
FEEDBACK_TOOLS = ("report_feedback", "list_open_feedback", "get_feedback")
MAX_TEXT = 180
MAX_ITEMS = 32
MAX_OCCURRENCES = 128
MAX_PAGE = 16
_MAX_BIND = 7

_EVIDENCE_TOOLS = {
    "search": "catalog", "get": "catalog", "read": "catalog", "catalog": "catalog", "read_hit": "catalog",
    "capabilities": "catalog", "inspect_format": "catalog", "inspect_component": "catalog",
    "catalog_find": "catalog", "catalog_get": "catalog",
    "probe": "observation", "inspect": "observation", "run": "observation", "preview": "observation",
    "case_status": "observation", "explain": "observation", "operation_preview": "observation",
    "test": "validation", "evaluate": "validation",
    "draft": "draft", "repair": "draft", "stage": "draft",
    "module.inspect":"observation","module.preview":"observation",
    "module.search":"catalog","module.read":"catalog","module.test":"validation",
    "module.draft":"draft","module.repair":"draft","module.stage":"draft",
    "class.inspect":"observation","class.preview":"observation",
    "class.search":"catalog","class.read":"catalog","class.test":"validation",
    "class.draft":"draft","class.repair":"draft","class.stage":"draft",
    "asset.inspect":"catalog","asset.search":"catalog","asset.read":"catalog",
    "asset.chain_find":"catalog","asset.chain_read":"catalog",
    "asset.chain_preview":"observation","asset.preview":"observation",
    "asset.test":"validation","asset.draft":"draft","asset.repair":"draft","asset.stage":"draft",
}


def validate_feedback_text(value):
    """Provider-side syntactic guard; domain binding separately checks known input corpus.

    Explicit concise prose only, not a raw record, URL, command, JSON, credential,
    reasoning trace or encoded blob. Free text is still untrusted owner material,
    not a DLP classification or a command to execute.
    """
    _need(type(value) is dict and set(value) == {"problem", "requested"}, "feedback.invalid_text")
    for s in value.values():
        _need(type(s) is str and 1 <= len(s) <= MAX_TEXT and len(s.encode("utf-8", errors="surrogatepass")) <= MAX_TEXT * 4
              and s == s.strip() and unicodedata.normalize("NFC", s) == s
              and any(ch.isalpha() for ch in s)
              and all(unicodedata.category(ch)[0] in ("L", "M", "N") or ch in " .,;:?!()-_\'" for ch in s)
              and all(len(word) <= 48 for word in s.split())
              and not re.search(r"\d{4,}|(?:\d{1,3}\.){3}\d{1,3}|(?:https?|file|ftp):|(?:bearer|passwd|password|api[_ -]?key|secret)\s*:", s, re.I)
              and "begin private key" not in s.casefold(), "feedback.invalid_text")
    return deepcopy(value)


# These are public fixed runtime/contract literals, not the outcome of a
# particular held-out case. Never add dynamic field/path/value strings here.
_PUBLIC_OUTCOMES = frozenset({
    "unique_match", "unknown_format", "ambiguous_parser", "parser_error", "candidate_rejected",
    "normalization_error", "normalized", "taxonomy_error", "classified",
})
_PUBLIC_DIAGNOSTICS = frozenset({
    "parser.multiple", "parser.decode", "parser.no_match",
    "normalization.unconfirmed_parser", "normalization.profile_missing",
    "taxonomy.unconfirmed_normalization", "taxonomy.no_class", "taxonomy.multiple_classes",
    "taxonomy.missing_capability",
})
_PUBLIC_CONTROL_CATEGORIES = frozenset(("positive", "negative", "boundary"))
FEEDBACK_REJECTIONS = frozenset({
    "feedback.invalid_text", "feedback.corpus_copy", "feedback.binding_conflict",
    "feedback.evidence_unavailable", "feedback.denied",
})


def feedback_rejection(exc):
    """Return a catalogue code only. Never forward arbitrary exception text."""
    if isinstance(exc, FeedbackError) and len(exc.args) == 1:
        value = exc.args[0]
        if type(value) is str and value in FEEDBACK_REJECTIONS:
            return value
    return "feedback.denied"


def reject_corpus_copy(text, corpora, *, owner=None):
    """Refuse copied literal samples/held-out values, not fixed protocol metadata.

    Domain constructors validated the exact training/controls envelopes. Exempt
    only public fixed literals at those *top-level typed metadata positions*.
    An event value, path, residual, dynamic diagnostic or unexpected tree that
    happens to contain the very same string still receives the strict screen.
    This is conservative exact-copy protection, not general semantic redaction.
    """
    value = validate_feedback_text(text)
    candidate = " ".join(value.values()).casefold()

    def visit(part, *, root=False):
        if type(part) is str:
            norm = part.strip().casefold()
            _need(not ((len(norm) >= (4 if root else 8)) and norm in candidate), "feedback.corpus_copy")
        elif type(part) in (tuple, list):
            for child in part:
                visit(child, root=root)
        elif type(part) is dict:
            for child in part.values():
                visit(child)

    def projection(obj):
        if type(obj) is not dict:
            visit(obj)
            return
        for field, item in obj.items():
            if field == "outcome" and type(item) is str and item in _PUBLIC_OUTCOMES:
                continue
            if field == "diagnostics" and type(item) is list:
                for code in item:
                    if type(code) is not str or code not in _PUBLIC_DIAGNOSTICS:
                        visit(code)
                continue
            # Do not recursively classify metadata by key name: fields, captures,
            # values, lineage and arbitrary raw trees are still private data.
            visit(item)

    def envelope(obj):
        if type(obj) is not dict or set(obj) != {"scope", "upstream_ref", "observation_id", "stage"}:
            visit(obj, root=True)
            return
        for field, item in obj.items():
            if field == "stage":
                projection(item)
            else:
                visit(item)

    # Only the trusted domain binding supplies this owner and canonical tuple.
    # Any nonstandard calling shape keeps the older, stricter generic screen.
    if owner not in ("parser", "normalization", "taxonomy") or type(corpora) not in (tuple, list) or len(corpora) != 2:
        visit(corpora, root=True)
        return value
    training, controls = corpora
    if type(training) not in (tuple, list) or type(controls) not in (tuple, list):
        visit(corpora, root=True)
        return value
    for row in training:
        if owner == "parser":
            visit(row, root=True)
        else:
            envelope(row)
    input_key = "raw" if owner == "parser" else "upstream"
    for row in controls:
        if type(row) is not dict or set(row) != {"id", "category", input_key, "expected"}:
            visit(row, root=True)
            continue
        visit(row["id"])
        if type(row["category"]) is not str or row["category"] not in _PUBLIC_CONTROL_CATEGORIES:
            visit(row["category"])
        if owner == "parser":
            visit(row[input_key])
        else:
            envelope(row[input_key])
        projection(row["expected"])
    return value

def _enum(xs): return {"type": "string", "enum": list(xs)}
def _int(lo, hi): return {"type": "integer", "minimum": lo, "maximum": hi}
_FLAG = {"type": "boolean"}
_CODES = {"category": _enum(CATEGORIES), "problem": _enum(PROBLEMS), "remedy": _enum(REMEDIES),
          "blocking": _FLAG, "evidence": _enum(EVIDENCE)}
_STATUS = {"occurrences": _int(1, MAX_OCCURRENCES), "status": _enum(STATUSES)}


def descriptors(owner, scope):
    """Finite control schemas; text cannot enter F03 args or output data."""
    def schema(name, fields):
        return Schema(name, "1.0.0", {"type": "object", "properties": deepcopy(fields),
                                     "required": list(fields), "additionalProperties": False})
    key = {"feedback_slot": _int(1, MAX_ITEMS)}
    rows = [
        ("report_feedback", "draft_mutation", {"slot": _int(0, _MAX_BIND), **_CODES},
         {**key, "created": _FLAG, **_STATUS}),
        ("list_open_feedback", "read", {"after": _int(0, MAX_ITEMS), "limit": _int(1, MAX_PAGE)},
         {"slots": {"type": "array", "items": _int(1, MAX_ITEMS), "maxItems": MAX_PAGE, "uniqueItems": True},
          "next_after": _int(0, MAX_ITEMS), "complete": _FLAG}),
        ("get_feedback", "read", key, {**key, **_CODES, **_STATUS}),
    ]
    for name, effect, args, out in rows:
        full = owner + "." + name
        inp, output = schema(full + ".input", args), schema(full + ".output", out)
        permissions = (owner + ".feedback.write" if effect == "draft_mutation" else owner + ".feedback.read",)
        pin = _ref(scope, "tool", {"id": full, "version": "1.0.0", "owner": owner, "effect": effect,
                                  "input": asdict(inp), "output": asdict(output), "permissions": list(permissions)})
        yield ToolDescriptor(full, "1.0.0", owner, effect, ("owner", "domain", "worker"), permissions,
                             "local", "readback", pin, inp, output)


class FeedbackJournal:
    """Same protected SQLite connection/transactions as the owner domain.

    Each coordinate includes scope, owner, externally frozen owner-input binding,
    and task. No model-chosen scope, peer-owner read, cross-task copy or requirement
    mutation. All database methods run under the caller's existing lock/transaction.
    """
    def __init__(self, db, scope, owner, binding, inputs, *, read_result):
        self.db, self.scope, self.owner = db, deepcopy(scope), owner
        self.key = (_json(scope), owner, binding)
        self.inputs = [checked_ref(r, scope) for r in inputs]
        self.read_result = read_result
        db.executescript("""
          CREATE TABLE IF NOT EXISTS k09_feedback_binding(
            scope TEXT NOT NULL, owner TEXT NOT NULL, binding TEXT NOT NULL, task TEXT NOT NULL,
            slot INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY(scope,owner,binding,task,slot));
          CREATE TABLE IF NOT EXISTS k09_feedback_basis(
            n INTEGER PRIMARY KEY, scope TEXT NOT NULL, owner TEXT NOT NULL, binding TEXT NOT NULL, task TEXT NOT NULL,
            selector TEXT NOT NULL, result_id TEXT NOT NULL, ref TEXT NOT NULL, tool TEXT NOT NULL,
            UNIQUE(scope,owner,binding,task,result_id));
          CREATE INDEX IF NOT EXISTS k09_basis_select ON k09_feedback_basis(scope,owner,binding,task,selector,n);
          CREATE TABLE IF NOT EXISTS k09_feedback_issue(
            scope TEXT NOT NULL, owner TEXT NOT NULL, binding TEXT NOT NULL, task TEXT NOT NULL,
            slot INTEGER NOT NULL, issue_key TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL,
            PRIMARY KEY(scope,owner,binding,task,slot), UNIQUE(scope,owner,binding,task,issue_key));
          CREATE TABLE IF NOT EXISTS k09_feedback_occurrence(
            n INTEGER PRIMARY KEY, scope TEXT NOT NULL, owner TEXT NOT NULL, binding TEXT NOT NULL, task TEXT NOT NULL,
            slot INTEGER NOT NULL, operation TEXT NOT NULL, body TEXT NOT NULL,
            UNIQUE(scope,owner,binding,task,operation));
          CREATE INDEX IF NOT EXISTS k09_occurrence_slot ON k09_feedback_occurrence(scope,owner,binding,task,slot,n);
          CREATE TABLE IF NOT EXISTS k09_feedback_snapshot(
            scope TEXT NOT NULL, owner TEXT NOT NULL, binding TEXT NOT NULL, task TEXT NOT NULL,
            slot INTEGER NOT NULL, digest TEXT NOT NULL, body TEXT NOT NULL,
            PRIMARY KEY(scope,owner,binding,task,digest));
          CREATE TABLE IF NOT EXISTS k09_feedback_review(
            n INTEGER PRIMARY KEY, scope TEXT NOT NULL, owner TEXT NOT NULL, binding TEXT NOT NULL, task TEXT NOT NULL,
            slot INTEGER NOT NULL, body TEXT NOT NULL);
        """)
        self._where = "scope=? AND owner=? AND binding=? AND task=?"

    def _key(self, task):
        return (*self.key, validate_contract("ID", task))

    def bind(self, task, step, slot, text, *, authorized, corpora):
        _need(authorized is True and type(slot) is int and 0 <= slot <= _MAX_BIND)
        value = reject_corpus_copy(text, corpora, owner=self.owner)
        b = {"task": task, "step": validate_contract("ID", step), "slot": slot, "feedback": value}
        key = (*self._key(task), slot)
        self.db.execute("INSERT OR IGNORE INTO k09_feedback_binding VALUES(?,?,?,?,?,?)", (*key, _json(b)))
        got = self._bound(task, slot)
        _need(got == b, "feedback.binding_conflict")
        return _ref(self.scope, "research_feedback_text", b)

    def _bound(self, task, slot):
        r = self.db.execute("SELECT body FROM k09_feedback_binding WHERE " + self._where + " AND slot=?",
                            (*self._key(task), slot)).fetchone()
        _need(r is not None, "feedback.text_unbound")
        return load_json(r[0])

    def observe(self, call, result_ref):
        selector = _EVIDENCE_TOOLS.get(call.tool_id.split(".", 1)[1])
        if selector is None:
            return
        r = checked_ref(result_ref, self.scope)
        _need(r["entity"]["kind"] == "tool_result")
        k = (*self._key(call.task_id), r["entity"]["id"])
        self.db.execute("""INSERT OR IGNORE INTO k09_feedback_basis(scope,owner,binding,task,selector,result_id,ref,tool)
                           VALUES(?,?,?,?,?,?,?,?)""", (*self._key(call.task_id), selector, r["entity"]["id"], _json(r), call.tool_id))
        old = self.db.execute("SELECT selector,ref,tool FROM k09_feedback_basis WHERE " + self._where + " AND result_id=?", k).fetchone()
        _need(tuple(old) == (selector, _json(r), call.tool_id), "feedback.basis_conflict")

    def _basis(self, task, selector, *, exact=None):
        _need(selector in EVIDENCE)
        if selector == "task_inputs":
            _need(exact is None)
            return None
        key = self._key(task)
        sql = "SELECT ref FROM k09_feedback_basis WHERE " + self._where + " AND selector=?"
        params = (*key, selector)
        if exact is not None:
            sql += " AND result_id=?"
            params += (checked_ref(exact, self.scope)["entity"]["id"],)
        r = self.db.execute(sql + " ORDER BY n DESC LIMIT 1", params).fetchone()
        _need(r is not None, "feedback.evidence_unavailable")
        ref = load_json(r[0])
        _need(exact is None or ref == exact, "feedback.basis_conflict")
        self.read_result(task, ref)   # live owner/catalog authorization, not a model attestation
        return ref

    def _observed(self, task, selector, ref):
        if ref is None:
            _need(selector == "task_inputs")
            return None
        row = self.db.execute("SELECT selector,ref,tool FROM k09_feedback_basis WHERE " + self._where + " AND result_id=?",
                              (*self._key(task), ref["entity"]["id"])).fetchone()
        _need(row is not None and row[0] == selector and load_json(row[1]) == ref and
              _EVIDENCE_TOOLS.get(row[2].split(".",1)[1]) == selector and row[2].split(".",1)[0] == self.owner,
              "feedback.basis_conflict")
        summary = self.read_result(task, ref)
        _need(type(summary) is dict and len(canonical_json(summary)) <= 8192, "feedback.integrity")
        return {"tool": row[2], "ref": ref, "summary": summary}

    def preconditions(self, task, args):
        b = self._bound(task, args["slot"])
        refs = [_ref(self.scope, "research_feedback_text", b)]
        basis = self._basis(task, args["evidence"])
        if basis is not None:
            refs.append(basis)
        return tuple(refs)

    def _issue(self, task, slot):
        _need(type(slot) is int and 1 <= slot <= MAX_ITEMS)
        r = self.db.execute("SELECT body,status,issue_key FROM k09_feedback_issue WHERE " + self._where + " AND slot=?",
                            (*self._key(task), slot)).fetchone()
        _need(r is not None, "feedback.not_found")
        body = load_json(r[0])
        _need(content_digest(body) == r[2] and r[1] in STATUSES, "feedback.integrity")
        return body, r[1]

    def _occurrences(self, task, slot):
        return [load_json(r[0]) for r in self.db.execute(
            "SELECT body FROM k09_feedback_occurrence WHERE " + self._where + " AND slot=? ORDER BY n",
            (*self._key(task), slot))]

    def _reviews(self, task, slot):
        return [load_json(r[0]) for r in self.db.execute(
            "SELECT body FROM k09_feedback_review WHERE " + self._where + " AND slot=? ORDER BY n",
            (*self._key(task), slot))]

    def _view(self, task, slot):
        issue, status = self._issue(task, slot)
        occurrences = self._occurrences(task, slot)
        _need(occurrences and issue["task"] == task and issue["owner"] == self.owner
              and issue["scope"] == self.scope and issue["inputs"] == self.inputs, "feedback.integrity")
        # An issue cannot prolong a revoked permission on another owner result.
        for occurrence in occurrences:
            basis = occurrence["result_ref"]
            _need(occurrence["task"] == task and occurrence["owner"] == self.owner and occurrence["slot"] == slot
                  and occurrence["issue_digest"] == content_digest(issue)
                  and (basis is None) == (issue["codes"]["evidence"] == "task_inputs"), "feedback.integrity")
            b = self._bound(task, occurrence["author_slot"])
            _need(b["step"] == occurrence["step"] and b["feedback"] == issue["feedback"]
                  and _ref(self.scope, "research_feedback_text", b) == occurrence["text_ref"], "feedback.integrity")
            _need(self._observed(task, issue["codes"]["evidence"], basis) == occurrence["observed"],
                  "feedback.integrity")
        reviews = self._reviews(task, slot)
        _need(status == (reviews[-1]["status"] if reviews else "open"), "feedback.integrity")
        for review in reviews:
            checked_ref(review["prior_ref"], self.scope)
            checked_ref(review["evidence_ref"], self.scope)
        data = {"feedback_slot": slot, **issue["codes"], "occurrences": len(occurrences), "status": status}
        protected = {"issue": issue, "occurrences": occurrences, "reviews": reviews, "status": status}
        return data, protected, _ref(self.scope, "research_feedback", protected)

    def _snapshot(self, task, slot, record, ref):
        digest = ref["content_digest"]
        key = (*self._key(task), digest)
        self.db.execute("INSERT OR IGNORE INTO k09_feedback_snapshot VALUES(?,?,?,?,?,?,?)",
                        (*self._key(task), slot, digest, _json(record)))
        r = self.db.execute("SELECT slot,body FROM k09_feedback_snapshot WHERE " + self._where + " AND digest=?",
                            key).fetchone()
        _need(tuple(r) == (slot, _json(record)), "feedback.integrity")
        return ref

    def report(self, call, *, authorized, prefix=()):
        _need(authorized is True and call.scope == self.scope and list(call.input_refs) == self.inputs)
        args, task = call.typed_args["data"], call.task_id
        b = self._bound(task, args["slot"])
        _need(b["step"] == call.step_id)
        bind_ref = _ref(self.scope, "research_feedback_text", b)
        refs = list(call.precondition_refs)
        n = len(prefix)
        _need(refs[:n+1] == [*prefix, bind_ref] and len(refs) == n + (1 if args["evidence"] == "task_inputs" else 2))
        basis = self._basis(task, args["evidence"], exact=None if len(refs) == n+1 else refs[-1])
        codes = {k: args[k] for k in _CODES}
        issue = {"format": "ares.research-feedback/1", "scope": self.scope, "owner": self.owner, "task": task,
                 "inputs": self.inputs, "codes": codes, "feedback": validate_feedback_text(b["feedback"])}
        key, digest = self._key(task), content_digest(issue)
        existing = self.db.execute("SELECT slot FROM k09_feedback_issue WHERE " + self._where + " AND issue_key=?",
                                   (*key, digest)).fetchone()
        created = existing is None
        if created:
            slot = self.db.execute("SELECT COALESCE(MAX(slot),0)+1 FROM k09_feedback_issue WHERE " + self._where,
                                   key).fetchone()[0]
            _need(slot <= MAX_ITEMS, "feedback.limit")
            self.db.execute("INSERT INTO k09_feedback_issue VALUES(?,?,?,?,?,?,?,?)",
                            (*key, slot, digest, _json(issue), "open"))
        else:
            slot = existing[0]
            _need(self._issue(task, slot)[0] == issue, "feedback.integrity")
        operation = validate_contract("ID", call.operation_id)
        occurrence = {"issue_digest": digest, "slot": slot, "task": task, "owner": self.owner,
                      "step": validate_contract("ID", call.step_id), "operation": operation,
                      "invocation": validate_contract("ID", call.invocation_id), "result_ref": basis,
                      "text_ref": bind_ref, "author_slot": args["slot"], "created": created,
                      "observed": self._observed(task, args["evidence"], basis)}
        prior = self.db.execute("SELECT body FROM k09_feedback_occurrence WHERE " + self._where + " AND operation=?",
                                (*key, operation)).fetchone()
        if prior:
            occurrence["created"] = load_json(prior[0])["created"]
            _need(load_json(prior[0]) == occurrence, "feedback.operation_conflict")
        else:
            used = self.db.execute("SELECT COUNT(*) FROM k09_feedback_occurrence WHERE " + self._where, key).fetchone()[0]
            _need(used < MAX_OCCURRENCES, "feedback.limit")
            self.db.execute("""INSERT INTO k09_feedback_occurrence(scope,owner,binding,task,slot,operation,body)
                               VALUES(?,?,?,?,?,?,?)""", (*key, slot, operation, _json(occurrence)))
        data, record, snapshot_ref = self._view(task, slot)
        self._snapshot(task, slot, record, snapshot_ref)
        effect = _ref(self.scope, "research_feedback_occurrence", occurrence)
        response = {"feedback_slot": slot, "created": occurrence["created"],
                    **{k: data[k] for k in _STATUS}}
        return response, (effect, snapshot_ref, *(() if basis is None else (basis,))), effect

    def list_open(self, task, args):
        key = self._key(task)
        after, limit = args["after"], args["limit"]
        rows = self.db.execute("SELECT slot FROM k09_feedback_issue WHERE " + self._where +
                               " AND slot>? AND status IN ('open','verified') ORDER BY slot LIMIT ?",
                               (*key, after, limit+1)).fetchall()
        slots = [r[0] for r in rows[:limit]]
        views = [self._view(task, slot) for slot in slots]
        complete = len(rows) <= limit
        return {"slots": slots, "next_after": 0 if complete else slots[-1], "complete": complete}, tuple(
            self._snapshot(task, slot, v[1], v[2]) for slot, v in zip(slots, views, strict=True))

    def get(self, task, slot):
        data, record, ref = self._view(task, slot)
        return data, deepcopy(record["issue"]["feedback"]), (self._snapshot(task, slot, record, ref),)

    def recheck(self, task, tool, data):
        """Cached tool receipts remain immutable; disclosure still obeys live grants."""
        if tool in ("report_feedback", "get_feedback"):
            self._view(task, data["feedback_slot"])
        elif tool == "list_open_feedback":
            for slot in data["slots"]:
                self._view(task, slot)

    def read_owner(self, task, slot, authorize, *, exact_ref=None):
        obj = {"scope": self.scope, "owner": self.owner, "task": task, "inputs": self.inputs, "slot": slot}
        _need(callable(authorize) and authorize("feedback.read", deepcopy(obj)) is True)
        _, current, ref = self._view(task, slot)
        record = current
        if exact_ref is not None:
            row = self.db.execute("SELECT slot,body FROM k09_feedback_snapshot WHERE " + self._where + " AND digest=?",
                                  (*self._key(task), checked_ref(exact_ref, self.scope)["content_digest"])).fetchone()
            _need(row is not None and row[0] == slot, "feedback.not_found")
            historical = load_json(row[1])
            _need(_ref(self.scope, "research_feedback", historical) == exact_ref and historical["issue"] == current["issue"]
                  and historical["occurrences"] == current["occurrences"][:len(historical["occurrences"])]
                  and historical["reviews"] == current["reviews"][:len(historical["reviews"])], "feedback.integrity")
            record, ref = historical, exact_ref
        return {"ref": ref, **record}

    def review(self, task, slot, *, expected_ref, status, evidence_ref, authorize, verify):
        """Owner-only CAS/verification. Cannot publish, activate or satisfy any F02 task."""
        obj = {"scope": self.scope, "owner": self.owner, "task": task, "inputs": self.inputs, "slot": slot}
        _need(callable(authorize) and authorize("feedback.review", deepcopy(obj)) is True)
        _, record, prior = self._view(task, slot)
        _need(expected_ref == prior and status in {"open": ("verified", "rejected"),
                                                    "verified": ("resolved", "rejected")}.get(record["status"], ()),
              "feedback.stale_review")
        proof = checked_ref(evidence_ref, self.scope)
        _need(proof["entity"]["kind"] in ("validation_report", "evidence", "release")
              and callable(verify) and verify(deepcopy(record), status, deepcopy(proof)) is True,
              "feedback.unverified_review")
        _need(authorize("feedback.review", deepcopy(obj)) is True)
        fact = {"prior_ref": prior, "status": status, "evidence_ref": proof}
        self.db.execute("INSERT INTO k09_feedback_review(scope,owner,binding,task,slot,body) VALUES(?,?,?,?,?,?)",
                        (*self._key(task), slot, _json(fact)))
        self.db.execute("UPDATE k09_feedback_issue SET status=? WHERE " + self._where + " AND slot=?",
                        (status, *self._key(task), slot))
        _, result, ref = self._view(task, slot)
        return {"ref": self._snapshot(task, slot, result, ref), **result}
