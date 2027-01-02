"""K05 local protected research material; not F02, a domain registry or a public API.

Only trusted composition receives this capability. Persist bounded structured actions and
owner observations, not hidden reasoning, credentials, HTTP bodies or rejected output.
No implicit grant, customer data class, or cross-domain history. Use a private volume.
"""
from __future__ import annotations

import copy
import os
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from uuid import uuid4

from ._f04 import check_id, timestamp
from .contracts import canonical_json, content_digest, load_json, validate_contract
from .engine_types import EngineError, checked_ref, require
from .control_capacity import MAX_TASK_MODEL_CALLS
from .live_raw_contract import CATEGORY as LIVE_RAW_CATEGORY,check_source
from .live_derived_contract import CATEGORY as LIVE_DERIVED_CATEGORY,PROVISIONAL_CATEGORY,PROVISIONAL_TAXONOMY_CATEGORY,category as derived_category,check_source as check_derived_source

CATEGORY = "synthetic"
OWNERS = frozenset({"parser", "normalization", "taxonomy"})
MAX_CONTEXT_BYTES = 192 * 1024
MAX_RESULT_BYTES = 32 * 1024
MAX_OBSERVATION_BYTES = 32 * 1024
HISTORY_WINDOW = 32


def _encode(value, limit):
    try:
        data = canonical_json(value)
        require(len(data) <= limit, "resource.quota_exhausted")
        return data.decode("utf-8")
    except (ValueError, TypeError, RecursionError):
        raise EngineError("schema.invalid") from None


def _ref(scope, kind, value, until, category=CATEGORY):
    r = {"version": {"entity": {"scope": copy.deepcopy(scope), "kind": kind,
                                "id": str(uuid4())}, "revision": 1,
                     "content_digest": content_digest(value)},
         "content_kind": kind, "size_bytes": len(canonical_json(value)), "category": category}
    if until is not None:
        r["available_until"] = until
    return validate_contract("ProtectedRef", r)


class ResearchMaterial:
    """A scoped owner capability, independent SQLite DB; all policy bindings survive restart.

    The optional in-process guard is deliberately NOT restored from disk. A freshly
    constructed ResearchBridge has to install current owner/admission read guards.
    Deletion and volume encryption are operator responsibilities; revoke cuts off reads.
    """
    def __init__(self, path, scope, *, clock=None, live_source=None, derived_source=None):
        self.scope = validate_contract("Scope", scope)
        self._scope = canonical_json(self.scope).decode()
        self.live_source = None if live_source is None else check_source(live_source,material=True)
        self.derived_source=None if derived_source is None else check_derived_source(derived_source)
        require(self.derived_source is None or (self.live_source is None and str(path)==":memory:" and self.derived_source["scope"]==self.scope),"policy.denied")
        self.category = derived_category(self.derived_source) if self.derived_source is not None else CATEGORY if self.live_source is None else LIVE_RAW_CATEGORY
        require(self.live_source is None or (str(path)==":memory:" and self.live_source["scope"]==self.scope),"policy.denied")
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        if str(path) != ":memory:":
            file = Path(path)
            # SQLite may create temporary journals beside the DB: use a private directory.
            fd = os.open(file, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                st = os.fstat(fd)
                require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and
                        st.st_nlink == 1 and not (st.st_mode & 0o077), "policy.denied")
            finally:
                os.close(fd)
        self._db = sqlite3.connect(path, isolation_level="IMMEDIATE", check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        if self.live_source is not None or self.derived_source is not None:self._db.execute("PRAGMA temp_store=MEMORY")
        self._lock, self._guards = RLock(), {}
        with self._db:
            self._db.executescript("""
              PRAGMA foreign_keys=ON;
              CREATE TABLE IF NOT EXISTS k05_grant(
                scope TEXT NOT NULL, task TEXT NOT NULL, binding TEXT NOT NULL, active INTEGER NOT NULL,
                PRIMARY KEY(scope,task));
              CREATE TABLE IF NOT EXISTS k05_turn(
                n INTEGER PRIMARY KEY, scope TEXT NOT NULL, task TEXT NOT NULL, call TEXT NOT NULL,
                step TEXT NOT NULL, binding TEXT NOT NULL, context_ref TEXT NOT NULL, context TEXT NOT NULL,
                result_ref TEXT, result TEXT, resolved TEXT,
                UNIQUE(scope,call), UNIQUE(scope,task,step),
                FOREIGN KEY(scope,task) REFERENCES k05_grant(scope,task));
              CREATE INDEX IF NOT EXISTS k05_history ON k05_turn(scope,task,n);
              CREATE TABLE IF NOT EXISTS k05_observation(
                scope TEXT NOT NULL, task TEXT NOT NULL, result_id TEXT NOT NULL,
                digest TEXT NOT NULL, PRIMARY KEY(scope,task,result_id),
                FOREIGN KEY(scope,task) REFERENCES k05_grant(scope,task));
            """)

    def close(self):
        with self._lock:
            self._guards.clear()
            self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def authorize_task(self, task_ref, route_policy_ref, domain, *, synthetic_authorized=False,
                       research_id=None, available_until=None):
        """Owner attests that *all* permitted material for this exact task/route is synthetic.

        A research_id is correlation only. It is not authority to read another task.
        An existing grant is immutable. Revocation cannot be reversed by registering it again.
        """
        require(synthetic_authorized is True and self.category==CATEGORY and domain in OWNERS, "policy.denied")
        return self._authorize(task_ref,route_policy_ref,domain,research_id,available_until)

    def authorize_live_task(self,task_ref,route_policy_ref,domain,*,live_source,authorize,available_until):
        require(authorize is True and self.category==LIVE_RAW_CATEGORY and domain=="parser" and check_source(live_source,material=True)==self.live_source and type(available_until) is str,"policy.denied")
        until=timestamp(datetime.fromtimestamp(self.live_source["material_expires_at_epoch"],timezone.utc))
        require(available_until<=until and (datetime.fromisoformat(available_until.replace("Z","+00:00"))-self.clock()).total_seconds()<=self.live_source["max_raw_ttl_seconds"],"policy.denied")
        return self._authorize(task_ref,route_policy_ref,domain,None,available_until)

    def authorize_derived_task(self,task_ref,route_policy_ref,domain,*,derived_source,authorize,available_until):
        require(authorize is True and self.category in (LIVE_DERIVED_CATEGORY,PROVISIONAL_CATEGORY,PROVISIONAL_TAXONOMY_CATEGORY) and check_derived_source(derived_source)==self.derived_source and domain==self.derived_source["domain"] and type(available_until) is str,"policy.denied")
        until=timestamp(datetime.fromtimestamp(self.derived_source["expires_at_ms"]/1000,timezone.utc))
        require(available_until<=until,"policy.denied")
        return self._authorize(task_ref,route_policy_ref,domain,None,available_until)

    def _authorize(self,task_ref,route_policy_ref,domain,research_id,available_until):
        task = validate_contract("EntityRef", task_ref)
        policy = validate_contract("PolicyRef", route_policy_ref)
        require(task["scope"] == self.scope == policy["entity"]["scope"] and
                task["kind"] == "task", "scope.denied")
        if available_until is not None:
            validate_contract("ProtectedRef", _ref(self.scope, "research_context", {}, available_until,self.category))
            require(available_until > timestamp(self.clock()), "input.expired")
        binding = dict(task=task, route=policy, domain=domain,
                       research_id=check_id(research_id or task["id"]),
                       available_until=available_until, category=self.category)
        if self.live_source is not None:binding["live_source"]=copy.deepcopy(self.live_source)
        if self.derived_source is not None:binding["derived_source"]=copy.deepcopy(self.derived_source)
        encoded = _encode(binding, 4096)
        with self._lock, self._db:
            self._db.execute("INSERT OR IGNORE INTO k05_grant VALUES(?,?,?,1)",
                             (self._scope, task["id"], encoded))
            actual = self.grant(task, policy, domain)
            require(actual == binding, "policy.denied")
            return actual

    def grant(self, task_ref, route, domain=None):
        require(isinstance(task_ref, dict) and task_ref.get("scope") == self.scope, "scope.denied")
        with self._lock:
            row = self._db.execute("SELECT binding,active FROM k05_grant WHERE scope=? AND task=?",
                                   (self._scope, task_ref["id"])).fetchone()
            require(row is not None and row["active"] == 1, "policy.denied")
            g = load_json(row["binding"])
        require(g["task"] == task_ref and g["route"] == route and
                g["category"] == self.category and g.get("live_source")==self.live_source and g.get("derived_source")==self.derived_source and (domain is None or g["domain"] == domain), "policy.denied")
        require(g["available_until"] is None or timestamp(self.clock()) < g["available_until"], "input.expired")
        return g

    def revoke_task(self, task_id):
        check_id(task_id)
        with self._lock, self._db:
            self._db.execute("UPDATE k05_grant SET active=0 WHERE scope=? AND task=?", (self._scope, task_id))
            self._guards.pop(task_id, None)

    def _register_guard(self, task_id, guard):
        with self._lock:
            self._guards[check_id(task_id)] = guard

    def _pin_projection(self, task_id, result_ref, material):
        """Prevent changing protected side-material behind an immutable F03 compact result."""
        result_ref = checked_ref(result_ref, self.scope)
        _encode(material, MAX_OBSERVATION_BYTES)
        digest = content_digest({"ref": result_ref, "projection": material})
        key = (self._scope, task_id, result_ref["entity"]["id"])
        with self._lock, self._db:
            self._db.execute("INSERT OR IGNORE INTO k05_observation VALUES(?,?,?,?)", (*key, digest))
            r = self._db.execute("SELECT digest FROM k05_observation WHERE scope=? AND task=? AND result_id=?", key)
            require(r.fetchone()["digest"] == digest, "artifact.stale_validation")

    def _row(self, call_id):
        with self._lock:
            row = self._db.execute("SELECT * FROM k05_turn WHERE scope=? AND call=?",
                                   (self._scope, check_id(call_id))).fetchone()
            require(row is not None, "input.unavailable")
            return row

    def _open(self, binding, context):
        g = self.grant(binding["task"], binding["route"])
        call, step, task = check_id(binding["call"]), check_id(binding["step"]), binding["task"]["id"]
        encoded = _encode(context, MAX_CONTEXT_BYTES)
        bound = _encode(binding, 4096)
        r = _ref(self.scope, "research_context", context, g["available_until"],self.category)
        with self._lock, self._db:
            self._db.execute("""INSERT OR IGNORE INTO k05_turn
                (scope,task,call,step,binding,context_ref,context) VALUES(?,?,?,?,?,?,?)""",
                (self._scope, task, call, step, bound, _encode(r, 4096), encoded))
            row = self._row(call)
            require(row["binding"] == bound and row["context"] == encoded, "integrity.failed")
            return load_json(row["context_ref"])

    @staticmethod
    def _binding(request):
        return {"call": request.call_id, "step": request.step_id, "task": request.task_ref,
                "attempt": request.attempt_id, "epoch": request.epoch, "route": request.route_policy_ref}

    def context(self, request):
        """Called both by F04 pre-dispatch ACL and the provider immediately before constructing the POST."""
        require(request.scope == self.scope and request.data_categories == (self.category,) and
                request.permission_context == "scoped.research", "policy.denied")
        self.grant(request.task_ref, request.route_policy_ref)
        row = self._row(request.call_id)
        env = load_json(row["context"])
        require(load_json(row["binding"]) == self._binding(request)
                and request.context_ref == load_json(row["context_ref"])
                and content_digest(env) == request.context_ref["version"]["content_digest"]
                and len(canonical_json(env)) == request.context_ref["size_bytes"], "integrity.failed")
        with self._lock:
            guard = self._guards.get(row["task"])
        require(guard is not None, "policy.denied")
        guard(request, env)  # do not hold material DB mutex while consulting owner/F02
        return env

    def _save_result(self, request, action):
        # This may be a late provider result: preserve measured accounting. Business
        # read/act remains protected by the live grant, admission and scope checks.
        row = self._row(request.call_id)
        require(request.scope == self.scope and load_json(row["binding"]) == self._binding(request)
                and load_json(row["context_ref"]) == request.context_ref, "scope.denied")
        encoded = _encode(action, MAX_RESULT_BYTES)
        until = request.context_ref.get("available_until")
        r = _ref(self.scope, "research_decision", action, until,self.category)
        with self._lock, self._db:
            self._db.execute("""UPDATE k05_turn SET result_ref=?,result=? WHERE scope=? AND call=?
                                AND result IS NULL""",
                             (_encode(r, 4096), encoded, self._scope, request.call_id))
            row = self._row(request.call_id)
            require(row["result"] == encoded, "integrity.failed")
            return load_json(row["result_ref"])

    def _settled(self, entry, task_ref, route):
        self.grant(task_ref, route)
        require(entry.get("scope") == self.scope and entry.get("state") == "settled", "effect.unknown")
        row = self._row(entry["call_id"])
        binding = load_json(row["binding"])
        require(binding["task"] == task_ref and binding["route"] == route, "scope.denied")
        require(row["result_ref"] is not None and load_json(row["result_ref"]) == entry["result_ref"],
                "integrity.failed")
        action = load_json(row["result"])
        ref = validate_contract("ProtectedRef", entry["result_ref"])
        require(ref["category"] == self.category and ref["version"]["entity"]["scope"] == self.scope
                and content_digest(action) == ref["version"]["content_digest"]
                and len(canonical_json(action)) == ref["size_bytes"], "integrity.failed")
        return binding, action

    def _record_resolution(self, call_id, wire):
        value = _encode(wire, 8192)
        with self._lock, self._db:
            self._db.execute("UPDATE k05_turn SET resolved=? WHERE scope=? AND call=? AND resolved IS NULL",
                             (value, self._scope, call_id))
            require(self._row(call_id)["resolved"] == value, "artifact.stale_validation")

    def _resolution(self, call_id):
        """Internal settled-call disposition read. Never invokes any tool."""
        value = self._row(call_id)["resolved"]
        return None if value is None else load_json(value)

    def _history(self, task_ref, route, *, limit=HISTORY_WINDOW):
        require(type(limit) is int and 1 <= limit <= MAX_TASK_MODEL_CALLS, "resource.quota_exhausted")
        self.grant(task_ref, route)
        with self._lock:
            rows = self._db.execute("""SELECT step,call,result,result_ref,resolved FROM k05_turn
                WHERE scope=? AND task=? AND resolved IS NOT NULL ORDER BY n DESC LIMIT ?""",
                (self._scope, task_ref["id"], limit)).fetchall()
        result = []
        for r in reversed(rows):
            a = load_json(r["result"])
            require(content_digest(a) == load_json(r["result_ref"])["version"]["content_digest"],
                    "integrity.failed")
            # Never repeat generated rule text, invalid output or arbitrary model prose in a transcript.
            item = {"call_id": r["call"], "step_id": r["step"],
                    **{k: copy.deepcopy(a[k]) for k in ("action", "tool_id", "args", "slot", "target", "reason") if k in a}}
            if a["action"] == "invalid":
                from .decision_diagnostics import checked_diagnostic
                d = checked_diagnostic(a.get("diagnostic"))
                if d is not None:
                    item["diagnostic"] = d  # fixed fields only; no rejected output
            if a["action"]=="propose_requirement":
                resolution=load_json(r["resolved"])
                if type(resolution) is dict and "neighbor_rejected" in resolution:
                    require(resolution=={"neighbor_rejected":"neighbor.proposal_rejected"},"integrity.failed")
                    item["local_rejection"]="neighbor.proposal_rejected"
            if a["action"] == "report_feedback":
                from .research_feedback import FEEDBACK_REJECTIONS
                resolution = load_json(r["resolved"])
                if type(resolution) is dict and "feedback_rejected" in resolution:
                    code = resolution["feedback_rejected"]
                    require(set(resolution) == {"feedback_rejected"} and type(code) is str
                            and code in FEEDBACK_REJECTIONS, "integrity.failed")
                    item["local_rejection"] = code  # safe code, not a domain invocation/result or raw text
            result.append(item)
        return result
