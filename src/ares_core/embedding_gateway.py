"""K08: one explicit embedding effect per scoped task + exact K02 pin.

Only the installation provisions deployments, material grants and budgets. K02
continues to own ranking/cache/registry reads; F04 owns every financial effect.
"""
from __future__ import annotations

import math
import os
import sqlite3
import stat
import struct
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import asdict, dataclass
from decimal import Decimal, localcontext
from pathlib import Path
from threading import RLock
from urllib.parse import urlsplit

from ._f04 import ControlError, check_time, timestamp, token, uid
from .contracts import canonical_json, content_digest, digest_bytes, load_json, validate_contract, validate_id
from .gateway import ContextAccess, ModelGateway, ModelRequest, ProviderResult
from .knowledge_search import (EmbeddingPin, EmbeddingProfile, EmbeddingReceipt, ProtectedHTTPEmbeddings,
                               SearchError, _metadata_text, _pin, _text, embedding_wire_body,
                               EMBEDDING_REQUEST_EXPLICIT, EMBEDDING_REQUEST_NEURALDEEP_MINIMAL, NEURALDEEP_MINIMAL_REVISION)
from .orchestration import LocalWorkflow


def _need(ok, code="embedding.egress_denied"):
    if not ok:
        raise SearchError(code)


def _json(obj):
    return canonical_json(obj).decode("utf-8")


def _reference(scope, id, kind, body, until, category="synthetic"):
    return validate_contract("ProtectedRef", {
        "version": {"entity": {"scope": scope, "kind": kind, "id": id},
                    "revision": 1, "content_digest": content_digest(body)},
        "content_kind": kind, "size_bytes": len(canonical_json(body)),
        "category": category, "available_until": until})


@dataclass(frozen=True)
class EmbeddingDeployment:
    """Owner-supplied *exact* linear input-only tariff, not a price recommendation.

    Do not configure a route with per-request, tiered, cached or other charges
    this profile cannot account for. The fixed token bound is an explicit
    per-call reservation, not measured usage, an invoice or a guessed tokenizer.
    """
    profile: EmbeddingProfile
    endpoint: str
    api_key_env: str
    payer: str
    route_kind: str
    currency: str
    input_price_per_million: str
    reserve_input_tokens: int
    timeout_seconds: int = 10
    included_plan_authorized: bool = False
    credential_version: str | None = None
    shared_resource_key: str | None = None
    data_category: str = "synthetic"
    request_shape: str = EMBEDDING_REQUEST_EXPLICIT

    def __post_init__(self):
        _need(type(self.profile) is EmbeddingProfile and type(self.timeout_seconds) is int
              and type(self.reserve_input_tokens) is int and 1 <= self.reserve_input_tokens <= 1_048_576
              and self.route_kind in ("customer_local", "customer_provider", "community_hosted")
              and self.payer == ("ares" if self.route_kind == "community_hosted" else "customer")
              and type(self.input_price_per_million) is str and len(self.input_price_per_million) <= 32,
              "embedding.config_invalid")
        # F04's finite token catalogue is narrower than K02's offline model labels.
        token(self.profile.model)
        token(self.profile.provider)
        validate_contract("Money", {"currency": self.currency, "amount": self.input_price_per_million})
        _need(type(self.included_plan_authorized) is bool, "embedding.config_invalid")
        if self.credential_version is not None: validate_id(self.credential_version)
        if self.shared_resource_key is not None: token(self.shared_resource_key)
        _need(self.data_category in ("synthetic","live_raw_teaching") and (self.data_category=="synthetic" or (self.route_kind=="customer_provider" and self.credential_version is not None and self.shared_resource_key is not None)),"embedding.config_invalid")
        _need(self.request_shape in (EMBEDDING_REQUEST_EXPLICIT,EMBEDDING_REQUEST_NEURALDEEP_MINIMAL),"embedding.config_invalid")
        if self.request_shape==EMBEDDING_REQUEST_NEURALDEEP_MINIMAL:
            _need(self.profile.revision==NEURALDEEP_MINIMAL_REVISION and self.route_kind=="customer_provider" and self.credential_version is not None and self.included_plan_authorized and Decimal(self.input_price_per_million)==0,"embedding.config_invalid")
        self.transport(None)  # validate literal HTTPS, env variable NAME, timeout; no key access or I/O
        host = urlsplit(self.endpoint).hostname
        rate = Decimal(self.input_price_per_million)
        _need((host in ("127.0.0.1", "::1") and not self.included_plan_authorized if self.route_kind == "customer_local"
               else ((self.route_kind == "customer_provider" and self.included_plan_authorized and rate == 0)
                     or (not self.included_plan_authorized and rate > 0))), "embedding.config_invalid")

    @property
    def resource_key(self):
        return self.shared_resource_key or self.profile.provider

    def check_input_bound(self, text):
        # Supported profiles have a byte-fallback tokenizer with at most 64 fixed
        # wrapper tokens. Count *all* outbound serialized bytes (including JSON
        # escapes), not characters, as a conservative bound before any reservation.
        wire = embedding_wire_body(self.profile,text,self.request_shape)
        _need(len(wire) + 64 <= self.reserve_input_tokens, "embedding.gateway_denied")

    def check_credential(self, credential_reader=None):
        # Only called for an already-authorized exact pin and active route. Never
        # persist/return the secret; K02 checks again at the physical boundary.
        k = credential_reader() if credential_reader is not None else os.environ.get(self.api_key_env)
        _need(type(k) is str and 0 < len(k) <= 4096 and all(32 < ord(c) < 127 for c in k), "embedding.credential_unavailable")

    def cost(self, tokens):
        with localcontext() as ctx:
            ctx.prec = 100
            amount = Decimal(self.input_price_per_million) * tokens / Decimal(1_000_000)
        return {"currency": self.currency, "amount": format(amount, "f")}

    def transport(self, gate, credential_reader=None):
        return ProtectedHTTPEmbeddings(self.profile, endpoint=self.endpoint, api_key_env=self.api_key_env,
                                       timeout_seconds=self.timeout_seconds, gateway=gate, credential_reader=credential_reader,
                                       global_only=self.credential_version is not None and self.route_kind == "customer_provider",request_shape=self.request_shape)


@dataclass(frozen=True)
class EmbeddingGrant:
    pin: EmbeddingPin
    call_id: str
    operation_id: str


class EmbeddingMaterial:
    """Protected local store; no plaintext query, projection, event, key or raw response.

    The invocation claim and the protected measured result are independently durable.
    The claim is NOT financial accounting and does not establish a successful send.
    """
    def __init__(self, path):
        p = Path(path)
        _need(str(path) != ":memory:" and bool(p.name), "embedding.cache_unavailable")
        try:
            parent = p.parent.stat()
            if os.name == "posix":
                _need(parent.st_uid == os.getuid() and not parent.st_mode & 0o077, "embedding.cache_unavailable")
            fd = os.open(p, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), 0o600)
            try:
                st = os.fstat(fd)
                _need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and (os.name != "posix" or
                      st.st_uid == os.getuid() and not st.st_mode & 0o077), "embedding.cache_unavailable")
            finally:
                os.close(fd)
            self._db = sqlite3.connect(p, isolation_level="IMMEDIATE", check_same_thread=False, timeout=10)
            self._db.row_factory = sqlite3.Row
            self._lock = RLock()
            with self._db:
                self._db.execute("PRAGMA synchronous=FULL")
                self._db.execute("""CREATE TABLE IF NOT EXISTS k08_grant_v1(
                  scope TEXT NOT NULL, task TEXT NOT NULL, pin TEXT NOT NULL, call TEXT NOT NULL,
                  op TEXT NOT NULL, step TEXT NOT NULL, context TEXT NOT NULL,
                  active INTEGER NOT NULL, opened TEXT, receipt TEXT, receipt_digest TEXT,
                  PRIMARY KEY(scope,task,pin), UNIQUE(scope,call), UNIQUE(scope,op))""")
        except (OSError, sqlite3.Error):
            raise SearchError("embedding.cache_unavailable") from None

    def close(self):
        with self._lock:
            self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _by_call(self, scope, call):
        with self._lock:
            r = self._db.execute("SELECT * FROM k08_grant_v1 WHERE scope=? AND call=?", (scope, call)).fetchone()
        _need(r is not None)
        return r

    def _lookup(self, scope, task, pin):
        with self._lock:
            r = self._db.execute("SELECT * FROM k08_grant_v1 WHERE scope=? AND task=? AND pin=?",
                                 (scope, task, content_digest(asdict(pin)))).fetchone()
        _need(r is not None and r["active"] == 1)
        return r

    def _grant(self, scope, ctx, pin):
        task = ctx["task"]["id"]
        with self._lock, self._db:
            self._db.execute("INSERT OR IGNORE INTO k08_grant_v1 VALUES(?,?,?,?,?,?,?,1,NULL,NULL,NULL)",
                             (scope, task, content_digest(asdict(pin)), uid(), uid(), uid(), _json(ctx)))
            r = self._lookup(scope, task, pin)
            _need(r["context"] == _json(ctx))  # immutable; no extend, revive or silently move to another payer/route
            return EmbeddingGrant(pin, r["call"], r["op"])

    def _revoke(self, scope, task, pin):
        with self._lock, self._db:
            self._db.execute("UPDATE k08_grant_v1 SET active=0 WHERE scope=? AND task=? AND pin=?",
                             (scope, task, content_digest(asdict(pin))))

    def _claim(self, row, claim):
        with self._lock, self._db:
            return self._db.execute("""UPDATE k08_grant_v1 SET opened=? WHERE scope=? AND call=?
                                    AND active=1 AND opened IS NULL""",
                                    (_json(claim), row["scope"], row["call"])).rowcount == 1

    def _reason(self, row, claim, reason):
        # Purely diagnostic: no cost, refund or authority to reopen a call. A lost
        # record is treated conservatively as pending. Never replace an actual receipt.
        with self._lock, self._db:
            self._db.execute("""UPDATE k08_grant_v1 SET opened=? WHERE scope=? AND call=?
                              AND opened=? AND receipt IS NULL""",
                             (_json(dict(claim, denied=reason)), row["scope"], row["call"], _json(claim)))

    def _record(self, row, claim, receipt):
        # A late but measurable effect still has a cost; retention/ACL checks apply to *return*.
        with self._lock, self._db:
            self._db.execute("""UPDATE k08_grant_v1 SET receipt=?,receipt_digest=? WHERE scope=? AND call=?
                             AND opened=? AND receipt IS NULL""",
                             (_json(receipt), content_digest(receipt), row["scope"], row["call"], _json(claim)))
            saved = self._by_call(row["scope"], row["call"])
            _need(saved["receipt"] == _json(receipt) and saved["opened"] == _json(claim),
                  "embedding.outcome_unknown")
            return saved


class EmbeddingGateway:
    """Narrow F04 composition. Its ModelGateway shares the existing scheduler, session,
    F02 effect ledger and F04 bucket tables (including with other gateway adapters).
    No route, grant, credential, default limit or fallback is installed here.
    """
    def __init__(self, session, scheduler, registry_session, material: EmbeddingMaterial,
                 deployment: EmbeddingDeployment, *, allowed_endpoints, platform_admin=False, credential_reader=None, before_intent=None):
        _need(type(deployment) is EmbeddingDeployment and type(allowed_endpoints) in (tuple, frozenset)
              and 1 <= len(allowed_endpoints) <= 8 and deployment.endpoint in allowed_endpoints
              and registry_session.scope == session.scope and scheduler.session is session, "embedding.config_invalid")
        self.session, self.scheduler, self.registry, self.material = session, scheduler, registry_session, material
        _need((credential_reader is None or callable(credential_reader)) and
              (deployment.credential_version is None) == (credential_reader is None), "embedding.config_invalid")
        _need(before_intent is None or callable(before_intent), "embedding.config_invalid")
        self._credential_reader = credential_reader
        self._before_intent = before_intent
        d = asdict(deployment)
        # Existing explicit profile receipts were hashed before this field. Do
        # not invalidate legacy readback or silently bind it to a new shape.
        if d['request_shape']==EMBEDDING_REQUEST_EXPLICIT:d.pop('request_shape')
        if d['shared_resource_key'] is None: d.pop('shared_resource_key')
        if d['data_category']=='synthetic':d.pop('data_category')
        if not d['included_plan_authorized'] and d['credential_version'] is None:
            d.pop('included_plan_authorized'); d.pop('credential_version')
        self.config, self._deployment = deployment, content_digest(d)
        self._flight = ContextVar("ares_exact_embedding_call", default=None)
        self.gateway = ModelGateway(session, scheduler, providers={deployment.resource_key: self._provider},
                                    context_access=self._access, platform_admin=platform_admin)
        self.workflow = LocalWorkflow(session, scheduler, self.gateway)

    def bind(self, admission_id, route_ref):
        """Only this narrow port goes into KnowledgeSearch; no grant or provider tools go to an agent."""
        return MeteredEmbeddings(self, admission_id, route_ref)

    def query_reader(self, planned_task_ref, route_ref, trusted_query):
        """Prepare a local-only resolver *before* the F03 task exists. No grants or sends."""
        return EmbeddingQueryReader(self, planned_task_ref, route_ref, trusted_query)

    def _owner(self, port):
        _need(isinstance(port, MeteredEmbeddings) and port._service is self)
        self.session.require_role("control", "operator")
        self.session.authorize("embedding.manage_grant", subject=port._task)

    def approve_document(self, port, ref, *, confirmed_synthetic=False, available_until):
        self._owner(port)
        _need(confirmed_synthetic is True and self.config.data_category=="synthetic")
        pin, _ = port._document(ref)
        return port._approve(pin, deepcopy(ref), available_until)

    def approve_query(self, port, trusted_query, *, confirmed_synthetic=False, available_until):
        self._owner(port)
        _need(confirmed_synthetic is True and self.config.data_category=="synthetic")
        return port._approve(port.query_pin(trusted_query), None, available_until)

    def approve_live_document(self,port,ref,*,authorize_live_metadata=False,available_until):
        self._owner(port);_need(authorize_live_metadata is True and self.config.data_category=="live_raw_teaching")
        pin,_=port._document(ref)
        return port._approve(pin,deepcopy(ref),available_until)

    def approve_live_query(self,port,trusted_query,*,authorize_live=False,available_until):
        self._owner(port);_need(authorize_live is True and self.config.data_category=="live_raw_teaching")
        return port._approve(port.query_pin(trusted_query),None,available_until)

    def revoke(self, port, pin):
        self._owner(port)
        self.material._revoke(self.session.scope_key, port._task["id"], pin)

    def _access(self, req):
        flight = self._flight.get()
        allowed = flight is not None and req == flight[0] and flight[1]() is True
        return ContextAccess(allowed, (self.config.data_category,), allowed and self.config.data_category=="synthetic")

    def _provider(self, req):
        # F04 calls us only after it won its durable handoff; no ambient dispatch context,
        # alternate backend, loop, paid retry, or permission to send a different input.
        flight = self._flight.get()
        _need(flight is not None and req == flight[0] and flight[1]() is True)
        _, _, send, row, claim = flight
        entry = self.gateway.get(req.call_id)
        _need(entry is not None and entry["state"] == "dispatched" and entry["operation_id"] == row["op"])
        receipt = send()  # K02 one-shot closure: rechecks grant/registry/attempt immediately before wire I/O
        _need(type(receipt) is EmbeddingReceipt and receipt.input_tokens == receipt.total_tokens,
              "embedding.outcome_unknown")  # an unknown billed category is NOT invented output or free
        tokens = receipt.input_tokens
        status = ("over_budget" if tokens > req.estimated_input_tokens else
                  "invalid_vector" if receipt.vector is None else "ok")
        body = {"format": "ares.embedding-receipt/1", "call": req.call_id, "op": req.operation_id,
                "context_digest": req.context_ref["version"]["content_digest"], "status": status,
                "input_tokens": tokens, "total_tokens": receipt.total_tokens, "cost": self.config.cost(tokens),
                "vector_le_f64": None if status != "ok" else
                    struct.pack(f"<{self.config.profile.dimensions}d", *receipt.vector).hex()}
        saved = self.material._record(row, claim, body)
        return self._measured(saved)[0]

    def _measured(self, row):
        _need(row["opened"] is not None and row["receipt"] is not None, "embedding.outcome_unknown")
        ctx, claim, rec = map(load_json, (row["context"], row["opened"], row["receipt"]))
        ti = rec["input_tokens"]
        _need(ctx["task"]["scope"] == self.session.scope and ctx["deployment"] == self._deployment
              and (rec["call"], rec["op"]) == (row["call"], row["op"])
              and rec["format"] == "ares.embedding-receipt/1" and rec["context_digest"] == content_digest(ctx)
              and claim["context_digest"] == rec["context_digest"] and rec["status"] in ("ok", "over_budget", "invalid_vector")
              and type(ti) is int and 0 <= ti <= 2**53-1 and rec["total_tokens"] == ti
              and rec["cost"] == self.config.cost(ti) and row["receipt_digest"] == content_digest(rec)
              and (ti > self.config.reserve_input_tokens) == (rec["status"] == "over_budget"),
              "embedding.outcome_unknown")
        vec = None
        if rec["status"] == "ok":
            raw = rec["vector_le_f64"]
            n = self.config.profile.dimensions
            _need(type(raw) is str and len(raw) == 16*n, "embedding.outcome_unknown")
            vec = struct.unpack(f"<{n}d", bytes.fromhex(raw))
            _need(math.isclose(math.hypot(*vec), 1, rel_tol=1e-12), "embedding.outcome_unknown")
        else:
            _need(rec["vector_le_f64"] is None, "embedding.outcome_unknown")
        ref = _reference(self.session.scope, row["call"], "embedding_result", rec, ctx["available_until"],self.config.data_category)
        return ProviderResult(ref, ti, 0, rec["cost"]), EmbeddingReceipt(vec, ti, ti), rec["status"]

    def _entry(self, row):
        entry = self.gateway.get(row["call"])  # includes current F04 read and result-reference ACLs
        _need(entry is not None and row["opened"] is not None, "embedding.outcome_unknown")
        claim = load_json(row["opened"])
        _need(entry["scope"] == self.session.scope and entry["operation_id"] == row["op"]
              and (entry["admission_id"], entry["epoch"]) == (claim["admission_id"], claim["epoch"])
              and entry["provider_resource_key"] == self.config.resource_key
              and entry["reserved_input_tokens"] == self.config.reserve_input_tokens
              and entry["reserved_output_tokens"] == 0
              and entry["estimated_max_cost"] == self.config.cost(self.config.reserve_input_tokens),
              "embedding.outcome_unknown")
        return entry

    def reconcile_saved_receipt(self, call_id):
        """Explicit ledger action only, including after revocation. Never sends, guesses or returns vectors."""
        self.session.require_role("ledger", "gateway", "operator")
        row = self.material._by_call(self.session.scope_key, call_id)
        self.session.authorize("gateway.account", subject=load_json(row["context"])["task"])
        entry = self._entry(row)
        _need(entry["state"] in ("dispatched", "unknown", "settled"), "embedding.outcome_unknown")
        measured, _, _ = self._measured(row)
        return self.gateway.reconcile(call_id, result=measured)


class EmbeddingQueryReader:
    """Pin an input before admission; resolve it later under that exact admitted task.

    Only this read-only callable (never the metered encoder) belongs in a domain.
    Empty, pending, revoked and foreign tasks fail closed, without a provider call.
    """
    def __init__(self, service, task_ref, route_ref, query):
        self._service = service
        self._task = validate_contract("EntityRef", task_ref)
        self._route = validate_contract("PolicyRef", route_ref)
        _need(self._task["kind"] == "task" and self._task["scope"] == service.session.scope ==
              self._route["entity"]["scope"])
        self._pin = _pin(service.session.scope, service.config.profile, _text(query, 512))

    @property
    def pin(self):
        return self._pin

    def __call__(self, task_id, pin):
        _need(task_id == self._task["id"] and type(pin) is EmbeddingPin and pin == self._pin)
        try:
            s = self._service
            t = s.session.get_task(task_id)
            a = s.scheduler.assert_attempt_admitted(task_id, t["active_attempt_id"], t["current_epoch"])
            return s.bind(a["admission_id"], self._route).readback(self.pin)
        except SearchError:
            raise
        except Exception:
            raise SearchError("embedding.egress_denied") from None


class MeteredEmbeddings:
    def __init__(self, service, admission_id, route_ref):
        self._service = service
        self._route = validate_contract("PolicyRef", route_ref)
        self._admission = service.scheduler.get(admission_id)
        self._task = self._admission["task_ref"]
        _need(self._task["scope"] == service.session.scope == self._route["entity"]["scope"])
        self._live()

    @property
    def profile(self):
        return self._service.config.profile

    def query_pin(self, query):
        return _pin(self._task["scope"], self.profile, _text(query, 512))

    def _document(self, ref):
        entry = self._service.registry.get_metadata(ref)
        _need(entry["ref"] == ref and ref["scope"] == self._task["scope"])
        text = _metadata_text(entry)  # same versioned K02 projection; never read K01 rule bodies or evidence
        return _pin(self._task["scope"], self.profile, text, ref), text

    def _live(self):
        s, a = self._service, self._admission
        cfg = s.config
        with s.session.atomic() as db:
            s.scheduler.assert_live(a["admission_id"], self._task["id"], a["attempt_id"], a["epoch"])
            task = s.session.get_task(self._task["id"])
            s.session.authorize("embedding.use", subject=self._task)
            # F04 has no public live route reader. Read its canonical route in the same
            # scoped transaction. This is an additional post-handoff/readback fence;
            # actual dispatch *always* goes through F04's own policy + quota checks.
            r = db.execute("SELECT revision,body FROM f04_route WHERE scope=? AND id=?",
                           (s.session.scope_key, self._route["entity"]["id"])).fetchone()
            _need(r is not None and self._route == {"entity": self._route["entity"], "revision": r[0]})
            p = load_json(r[1])
            _need(p["enabled"] is True and p["policy_id"] == self._route["entity"]["id"]
                  and p["owner_domain"] == task["owner_domain"] and p["allowed_categories"] == [cfg.data_category]
                  and p["requested_model"] == self.profile.model and p["provider_resource_key"] == cfg.resource_key
                  and (p["route_kind"], p["payer"]) == (cfg.route_kind, cfg.payer)
                  and (cfg.payer != "customer" or p["customer_authorized"] is True))
        return task["owner_domain"]

    def _approve(self, pin, ref, until):
        s = self._service
        _need(check_time(until) > timestamp(s.gateway.clock()))
        ctx = {"format": "ares.embedding-grant/1", "task": self._task, "route": self._route, "owner": self._live(),
               "deployment": s._deployment, "pin": asdict(pin), "document_ref": ref, "available_until": until}
        return s.material._grant(s.session.scope_key, ctx, pin)

    def _authorized(self, pin, current):
        s = self._service
        _need(type(pin) is EmbeddingPin and pin.profile == self.profile and pin.scope_digest == content_digest(self._task["scope"]))
        row = s.material._lookup(s.session.scope_key, self._task["id"], pin)
        ctx = load_json(row["context"])
        _need(ctx["format"] == "ares.embedding-grant/1" and ctx["task"] == self._task and ctx["route"] == self._route
              and ctx["owner"] == self._live() and ctx["deployment"] == s._deployment
              and ctx["available_until"] > timestamp(s.gateway.clock()) and ctx["pin"] == asdict(pin)
              and ((pin.purpose == "query" and pin.ref_digest is None and ctx["document_ref"] is None)
                   or (pin.purpose == "document" and self._document(ctx["document_ref"])[0] == pin))
              and current() is True)
        return row, ctx

    def _receipt(self, pin, current):
        s = self._service
        row, _ = self._authorized(pin, current)
        if row["opened"] is not None and load_json(row["opened"]).get("denied") is not None:
            raise SearchError("embedding.gateway_denied")
        entry = s._entry(row)
        if entry["state"] == "released":
            raise SearchError("embedding.gateway_denied")
        _need(entry["state"] == "settled", "embedding.outcome_unknown")
        result, receipt, status = s._measured(row)
        _need(entry["result_ref"] == result.result_ref and entry["actual_cost"] == result.actual_cost
              and entry["actual_input_tokens"] == result.actual_input_tokens and entry["actual_output_tokens"] == 0,
              "embedding.outcome_unknown")
        _need(status != "over_budget", "embedding.gateway_denied")
        _need(status == "ok", "embedding.invalid_vector")
        return receipt

    def readback(self, pin):
        """Local-only exact, live-authorized vector; a read cannot initiate or retry an effect."""
        try:
            return self._receipt(pin, lambda: True).vector
        except SearchError:
            raise
        except Exception:
            raise SearchError("embedding.gateway_denied") from None

    def encode(self, pin, text):
        return self.encode_checked(pin, text, lambda: True)

    def encode_checked(self, pin, text, current):
        """One explicit call, otherwise readback. No serialization of query or callback into F02/F04."""
        try:
            return self._encode(pin, text, current)
        except SearchError:
            raise
        except ControlError as exc:
            raise SearchError("embedding.outcome_unknown" if exc.code == "effect.unknown" else "embedding.gateway_denied") from None
        except Exception:
            raise SearchError("embedding.gateway_denied") from None

    def _encode(self, pin, text, current):
        s, a = self._service, self._admission
        _need(type(pin) is EmbeddingPin and type(text) is str and len(text) <= 8192 and callable(current)
              and digest_bytes(text.encode("utf-8")) == pin.text_digest)
        if pin.purpose == "query":
            _need(self.query_pin(text) == pin)
        row, ctx = self._authorized(pin, current)
        if row["opened"] is not None:
            return self._receipt(pin, current).vector
        s.config.check_input_bound(text)
        s.config.check_credential(s._credential_reader)
        ref = _reference(self._task["scope"], row["call"], "embedding_input", ctx, ctx["available_until"],s.config.data_category)
        cfg = s.config
        request = ModelRequest(row["call"], row["op"], self._task["scope"], self._task, a["attempt_id"], a["epoch"],
                               row["step"], self._route, self.profile.model, cfg.payer, cfg.route_kind, ref,
                               cfg.reserve_input_tokens, 0, cfg.cost(cfg.reserve_input_tokens),
                               min(a["expires_at"], ctx["available_until"]), (cfg.data_category,))
        claim = {"admission_id": a["admission_id"], "epoch": a["epoch"], "attempt": a["attempt_id"],
                 "context_digest": ref["version"]["content_digest"]}
        def live():
            self._authorized(pin, current)
            return True
        result = None
        def gate(p, send):
            nonlocal result
            _need(p == pin)
            # Even when F04 is lost/rebuilt, a claimed operation can *only* be read.
            if s._before_intent is not None:
                _need(s._before_intent(request) is True, 'embedding.rate_deferred')
            if s.material._claim(row, claim):
                key = s._flight.set((request, live, send, row, claim))
                try:
                    # LocalWorkflow maps genuine F04 quota/resource waits to WAIT_RESOURCE.
                    s.workflow.invoke(request, admission_id=a["admission_id"])
                except ControlError as exc:
                    # F04's invoke converts every provider-side exception to effect.unknown.
                    # A synchronous policy/quota refusal + absent/released ledger record
                    # proves our one-shot caller never handed the request to a provider.
                    # Persist the refusal; it never authorizes a retry, even on a new attempt.
                    if exc.code in ("resource.quota_exhausted", "resource.unavailable", "policy.denied",
                                    "input.expired", "model.not_dispatched"):
                        entry = s.gateway.get(request.call_id)
                        if entry is None or entry["state"] == "released":
                            s.material._reason(row, claim, exc.code)
                    raise SearchError("embedding.outcome_unknown" if exc.code == "effect.unknown"
                                      else "embedding.gateway_denied") from None
                finally:
                    s._flight.reset(key)
            result = self._receipt(pin, current)
            return result
        # K02's transport validates HTTPS, bounds and normalizes the response, and
        # rechecks the exact in-memory pin + live fence directly before a single POST.
        transport = cfg.transport(gate, s._credential_reader)
        if cfg.data_category=="synthetic":transport.approve_synthetic(pin,confirmed_synthetic=True)
        elif pin.purpose=="document":transport.approve_live_document(pin,authorize_live_metadata=True)
        else:transport.approve_live_query(pin,authorize_live=True)
        transport.encode_checked(pin, text, live)
        return result.vector  # original verified bytes, not an extra normalization pass
