"""Fail-closed, local Model Gateway. No live provider, credential, prompt or SDK.

Trusted composition installs adapters, verifies protected context and provisions policies.
SQLite reservations and F02 effect rows share a transaction, including after restart.
"""
from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import asdict, dataclass
from fractions import Fraction
from typing import Mapping, Protocol

from .contracts import content_digest, validate_contract
from .transport_provenance import TransportUnknown, checked_provenance, provenance
from ._f04 import (ControlError, check_id, count, dump, check_time, expires, provision, reject,
                   scope, timestamp, token, uid)


@dataclass(frozen=True)
class Limits:
    max_concurrent: int
    max_calls: int
    max_input_tokens: int
    max_output_tokens: int
    max_cost: dict


@dataclass(frozen=True)
class RoutePolicy:
    policy_id: str
    owner_domain: str
    provider_resource_key: str
    requested_model: str
    route_kind: str
    payer: str
    allowed_categories: tuple[str, ...]
    limits: Limits
    enabled: bool = True
    require_redaction: bool = True
    customer_authorized: bool = False   # explicit owner choice for this route only


@dataclass(frozen=True)
class ContextAccess:
    """Returned by the trusted current ACL/content-index adapter, not the task worker."""
    allowed: bool
    categories: tuple[str, ...]
    redacted: bool


@dataclass(frozen=True)
class ModelRequest:
    call_id: str
    operation_id: str
    scope: dict
    task_ref: dict
    attempt_id: str
    epoch: int
    step_id: str
    route_policy_ref: dict
    requested_model: str
    payer: str
    route_kind: str
    context_ref: dict
    estimated_input_tokens: int
    estimated_output_tokens: int
    estimated_max_cost: dict
    deadline: str
    data_categories: tuple[str,...]
    # Named permission catalogue, never a bearer token or caller-supplied grant.
    permission_context: str = "scoped.research"


@dataclass(frozen=True)
class ProviderResult:
    result_ref: dict
    actual_input_tokens: int
    actual_output_tokens: int
    actual_cost: dict
    provider_receipt_ref: dict | None = None


class ProviderPort(Protocol):
    def __call__(self, request: ModelRequest) -> ProviderResult: ...


class ContextAccessPort(Protocol):
    def __call__(self, request: ModelRequest) -> ContextAccess: ...


_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS f04_route(scope TEXT NOT NULL, id TEXT NOT NULL, revision INTEGER NOT NULL,
       body TEXT NOT NULL, PRIMARY KEY(scope,id))""",
    """CREATE TABLE IF NOT EXISTS f04_limit(installation TEXT NOT NULL, dimension TEXT NOT NULL,
       bucket TEXT NOT NULL, revision INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY(installation,dimension,bucket))""",
    """CREATE TABLE IF NOT EXISTS f04_call(scope TEXT NOT NULL, installation TEXT NOT NULL, call_id TEXT NOT NULL,
       operation_id TEXT NOT NULL, request_digest TEXT NOT NULL, reservation_id TEXT NOT NULL, admission_id TEXT NOT NULL,
       task_id TEXT NOT NULL, attempt_id TEXT NOT NULL, epoch INTEGER NOT NULL, provider TEXT NOT NULL, tenant TEXT NOT NULL,
       payer TEXT NOT NULL, route TEXT NOT NULL, request TEXT NOT NULL, created_at TEXT NOT NULL, lease_expires_at TEXT NOT NULL,
       state TEXT NOT NULL, reason TEXT, result TEXT, PRIMARY KEY(scope,call_id), UNIQUE(scope,operation_id),
       UNIQUE(scope,reservation_id))""",
    """CREATE TABLE IF NOT EXISTS f04_retired_call(scope TEXT NOT NULL,call_id TEXT NOT NULL,task_id TEXT NOT NULL,
       closed_at TEXT NOT NULL,PRIMARY KEY(scope,call_id))""",
    "CREATE INDEX IF NOT EXISTS f04_call_buckets ON f04_call(installation,provider,tenant,payer,route,state)",
]

_DIMS = {"provider":"provider","tenant":"tenant","payer":"payer","policy":"route"}


def _route_map(kind,payer):
    if kind not in {"community_hosted","customer_provider","customer_local"} or payer != ("ares" if kind=="community_hosted" else "customer"):
        reject("policy.denied")


def _money(m):
    m = validate_contract("Money", m)
    return m["currency"], Fraction(m["amount"])


def _limits(lim):
    for n in (lim.max_concurrent,lim.max_calls,lim.max_input_tokens,lim.max_output_tokens):
        count(n)
    _money(lim.max_cost)


def _wire(req):
    v = asdict(req)
    v["data_categories"] = list(req.data_categories)
    return v


def _categories(items):
    if type(items) not in (list,tuple) or not items or len(items)>64 or len(set(token(k) for k in items)) != len(items):
        reject("schema.invalid")
    return set(items)


class ModelGateway:
    def __init__(self, session, scheduler, *, providers: Mapping[str,ProviderPort] | None = None,
                 context_access: ContextAccessPort | None = None, clock=None, lease_seconds=120, platform_admin=False,
                 verify_not_applied=None):
        if scheduler.session is not session:
            raise ValueError("scheduler must use the same scoped session")
        self.session, self.scheduler = session, scheduler
        self.skey, self.scope = session.scope_key, scope(session)
        self.installation = self.scope["installation_id"]
        self.providers = dict(providers or {})
        self.verify_not_applied = verify_not_applied
        self.context_access = context_access
        self.clock = clock or scheduler.clock
        self.lease_seconds = lease_seconds
        self._platform_admin = platform_admin
        provision(session, _SCHEMA)

    def _bucket(self, dimension, key):
        if dimension=="tenant":
            if key != self.scope["tenant_id"]:
                reject("scope.denied")
        elif dimension=="payer":
            if key == "customer":
                return dump(["customer",self.scope["tenant_id"]])
            if key != "ares":
                reject("schema.invalid")
        elif dimension=="policy":
            return dump([self.skey,check_id(key)])
        elif dimension=="provider":
            token(key)
        else:
            reject("schema.invalid")
        return key

    def _set(self,c,dimension,key,limits,revision):
        _limits(limits); count(revision)
        bucket = self._bucket(dimension,key)
        r = c.execute("SELECT revision,body FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?",
                      (self.installation,dimension,bucket)).fetchone()
        if revision != (r["revision"] if r else 0):
            reject("revision.conflict")
        if r and json.loads(r["body"])["max_cost"]["currency"] != limits.max_cost["currency"]:
            reject("policy.denied")
        c.execute("""INSERT INTO f04_limit VALUES(?,?,?,?,?) ON CONFLICT(installation,dimension,bucket)
                     DO UPDATE SET revision=excluded.revision,body=excluded.body""",
                  (self.installation,dimension,bucket,revision+1,dump(asdict(limits))))
        return revision+1

    def set_limits(self, dimension, key, limits: Limits, *, expected_revision=0):
        """Trusted installation provisioning; a scoped caller cannot modify shared provider/payer caps."""
        self.session.require_role("control")
        if not self._platform_admin or dimension not in {"provider","tenant","payer"}:
            reject("scope.denied")
        with self.session.atomic() as c:
            self.session.authorize("gateway.configure_limits")
            return self._set(c,dimension,key,limits,expected_revision)

    def install_route(self, policy: RoutePolicy, *, expected_revision=0):
        self.session.require_role("control")
        check_id(policy.policy_id); token(policy.owner_domain); token(policy.requested_model); token(policy.provider_resource_key)
        _route_map(policy.route_kind,policy.payer); _categories(policy.allowed_categories)
        for b in (policy.enabled,policy.require_redaction,policy.customer_authorized):
            if type(b) is not bool:
                reject("schema.invalid")
        if policy.payer=="customer" and not policy.customer_authorized:
            reject("policy.denied")
        p = asdict(policy); p["allowed_categories"] = list(policy.allowed_categories)
        with self.session.atomic() as c:
            self.session.authorize("gateway.configure_route",subject={"kind":"policy","id":policy.policy_id,"scope":self.scope})
            rev = self._set(c,"policy",policy.policy_id,policy.limits,expected_revision)
            c.execute("""INSERT INTO f04_route VALUES(?,?,?,?) ON CONFLICT(scope,id)
                         DO UPDATE SET body=excluded.body,revision=excluded.revision""",
                      (self.skey,policy.policy_id,rev,dump(p)))
            return {"entity":{"kind":"policy","id":policy.policy_id,"scope":self.scope.copy()},"revision":rev}

    def _validate(self,r):
        if not isinstance(r,ModelRequest):
            reject("schema.invalid")
        for v in (r.call_id,r.operation_id,r.attempt_id,r.step_id):
            check_id(v)
        validate_contract("Scope",r.scope)
        if self.scope != r.scope:
            reject("scope.denied")
        for spec,ref in (("EntityRef",r.task_ref),("PolicyRef",r.route_policy_ref),("ProtectedRef",r.context_ref)):
            validate_contract(spec,ref)
        if (r.task_ref["scope"]!=self.scope or r.route_policy_ref["entity"]["scope"]!=self.scope
                or r.context_ref["version"]["entity"]["scope"]!=self.scope):
            reject("scope.denied")
        if r.task_ref["kind"]!="task" or r.route_policy_ref["entity"]["kind"]!="policy":
            reject("schema.invalid")
        if "content_digest" not in r.context_ref["version"]:
            reject("schema.invalid")
        count(r.epoch,1); count(r.estimated_input_tokens); count(r.estimated_output_tokens); token(r.requested_model)
        check_time(r.deadline); _money(r.estimated_max_cost); _categories(r.data_categories); _route_map(r.route_kind,r.payer)
        if r.permission_context != "scoped.research":
            reject("policy.denied")

    def _policy(self,c,r,admission_id):
        self.scheduler.assert_live(admission_id,r.task_ref["id"],r.attempt_id,r.epoch)
        self.session.authorize("gateway.dispatch",subject=r.task_ref)
        task = self.session.get_task(r.task_ref["id"])
        ts = timestamp(self.clock())
        if ts >= r.deadline or ts >= r.context_ref.get("available_until","~"):
            reject("input.expired")
        rr = c.execute("SELECT * FROM f04_route WHERE scope=? AND id=?",
                       (self.skey,r.route_policy_ref["entity"]["id"])).fetchone()
        if not rr or rr["revision"]!=r.route_policy_ref["revision"]:
            reject("policy.denied")
        pol = json.loads(rr["body"])
        if (not pol["enabled"] or pol["owner_domain"]!=task["owner_domain"] or pol["payer"]!=r.payer
                or pol["route_kind"]!=r.route_kind or pol["requested_model"]!=r.requested_model
                or (r.payer=="customer" and not pol["customer_authorized"])):
            reject("policy.denied")
        try:
            access = self.context_access(r) if self.context_access else None
        except Exception:
            access = None
        if (not isinstance(access,ContextAccess) or access.allowed is not True
                or pol["require_redaction"] and access.redacted is not True):
            reject("policy.denied")
        actual = _categories(access.categories)
        if (r.context_ref["category"] not in actual or actual != _categories(r.data_categories)
                or not actual <= set(pol["allowed_categories"])):
            reject("policy.denied")
        if pol["provider_resource_key"] not in self.providers:
            reject("resource.unavailable")
        return pol

    def _buckets(self,p):
        return {dim:self._bucket(dim,key) for dim,key in (
            ("provider",p["provider_resource_key"]),("tenant",self.scope["tenant_id"]),
            ("payer",p["payer"]),("policy",p["policy_id"]))}

    @staticmethod
    def _usage(row):
        # Confirmed calls use measured usage. UNKNOWN continues to consume *all* prior upper bounds.
        if row["state"] == "settled":
            r = json.loads(row["result"])
            return 0,1,r["actual_input_tokens"],r["actual_output_tokens"],_money(r["actual_cost"])
        r = json.loads(row["request"])
        return 1,1,r["estimated_input_tokens"],r["estimated_output_tokens"],_money(r["estimated_max_cost"])

    def _quota(self,c,r,buckets,exclude=None):
        cur, cost = _money(r.estimated_max_cost)
        for dim,bucket in buckets.items():
            policy = c.execute("SELECT body FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?",
                               (self.installation,dim,bucket)).fetchone()
            if not policy:
                reject("policy.denied")  # no unlimited inheritance
            lim = json.loads(policy[0])
            currency,cap = _money(lim["max_cost"])
            if cur != currency:
                reject("policy.denied")
            slots,calls,tin,tout,total = 1,1,r.estimated_input_tokens,r.estimated_output_tokens,cost
            col = _DIMS[dim]  # server-side fixed catalogue; no user SQL
            for row in c.execute("SELECT * FROM f04_call WHERE installation=? AND "+col+"=? AND state!='released'",
                                 (self.installation,bucket)):
                if exclude and (row["scope"],row["call_id"]) == exclude:
                    continue
                ss,cc,ii,oo,(ccy,v) = self._usage(row)
                if ccy != currency:
                    reject("policy.denied")
                slots+=ss; calls+=cc; tin+=ii; tout+=oo; total+=v
            if (slots>lim["max_concurrent"] or calls>lim["max_calls"] or tin>lim["max_input_tokens"]
                    or tout>lim["max_output_tokens"] or total>cap):
                reject("resource.quota_exhausted")

    def _row(self,c,call_id):
        check_id(call_id)
        return c.execute("SELECT * FROM f04_call WHERE scope=? AND call_id=?", (self.skey,call_id)).fetchone()

    def _view(self,row):
        req, state = json.loads(row["request"]), row["state"]
        ret = {"scope":self.scope.copy(),"call_id":row["call_id"],"operation_id":row["operation_id"],
               "reservation_id":row["reservation_id"],"admission_id":row["admission_id"],
               "epoch":row["epoch"],"state":state,"provider_resource_key":row["provider"],
               "reserved_input_tokens":req["estimated_input_tokens"],"reserved_output_tokens":req["estimated_output_tokens"],
               "estimated_max_cost":req["estimated_max_cost"],"created_at":row["created_at"],
               "lease_expires_at":row["lease_expires_at"],
               "accounting_status":"confirmed" if state in {"settled","released"} else ("unknown" if state=="unknown" else "estimated")}
        if row["result"]: ret.update(json.loads(row["result"]))
        if row["reason"]: ret["reason_code"] = row["reason"]
        return ret

    def _read(self,row):
        self.session.get_task(row["task_id"])
        self.session.authorize("gateway.read", subject={"kind":"task","id":row["task_id"],"scope":self.scope})
        if row["result"]:
            refs = json.loads(row["result"])
            self.session.authorize("gateway.read_result", subject=refs["result_ref"]["version"]["entity"])
            if "provider_receipt_ref" in refs:
                self.session.authorize("gateway.read_receipt", subject=refs["provider_receipt_ref"]["version"]["entity"])
        return self._view(row)

    def get(self,call_id):
        """Current scoped read, no send; absent and cross-tenant look alike."""
        self.session.require_role("gateway","ledger","worker","domain","operator","scheduler","reader","control")
        with self.session.atomic() as c:
            self.session.authorize("gateway.read")
            row = self._row(c,call_id)
            if not row: return None
            return self._read(row)

    def _fingerprint(self,r):
        return content_digest({"actor":self.session.principal,"request":_wire(r)})

    def _existing(self,c,r,admission_id):
        row = c.execute("SELECT * FROM f04_call WHERE scope=? AND (call_id=? OR operation_id=?)",
                        (self.skey,r.call_id,r.operation_id)).fetchone()
        if row and (row["request_digest"] != self._fingerprint(r) or row["admission_id"] != admission_id):
            reject("operation.key_conflict")
        return row

    def reserve(self,r: ModelRequest, *, admission_id):
        self._validate(r); check_id(admission_id)
        self.session.require_role("gateway","worker","domain")
        with self.session.atomic() as c:
            self.session.authorize("gateway.reserve",subject=r.task_ref)
            self.session.get_task(r.task_ref["id"])
            existing = self._existing(c,r,admission_id)
            if existing: return self._read(existing)
            if c.execute("SELECT 1 FROM f04_retired_call WHERE scope=? AND call_id=?",(self.skey,r.call_id)).fetchone():
                reject("model.not_dispatched")
            pol = self._policy(c,r,admission_id); buckets = self._buckets(pol)
            self._quota(c,r,buckets)
            sr = _wire(r); now = self.clock()
            self.session.begin_effect(r.task_ref["id"],r.operation_id,epoch=r.epoch,operation_id=uid(),
                                      request={"kind":"model.call","step_id":r.step_id,"call_id":r.call_id,"request_digest":self._fingerprint(r)})
            c.execute("INSERT INTO f04_call VALUES("+",".join("?"*20)+")",
                      (self.skey,self.installation,r.call_id,r.operation_id,self._fingerprint(r),uid(),admission_id,
                       r.task_ref["id"],r.attempt_id,r.epoch,buckets["provider"],buckets["tenant"],buckets["payer"],
                       buckets["policy"],dump(sr),timestamp(now),min(r.deadline,expires(now,self.lease_seconds)),"reserved",None,None))
            return self._view(self._row(c,r.call_id))

    def dispatch(self,r: ModelRequest, *, admission_id):
        """Commit the one-time handoff marker. Only the caller winning this transition may send."""
        self._validate(r); self.session.require_role("gateway","worker","domain")
        with self.session.atomic() as c:
            self.session.authorize("gateway.dispatch",subject=r.task_ref)
            row = self._existing(c,r,admission_id)
            if not row: reject("effect.not_found")
            if row["state"] != "reserved":
                reject("effect.unknown" if row["state"] in {"dispatched","unknown"} else "effect.not_dispatchable")
            if row["lease_expires_at"]<=timestamp(self.clock()):
                reject("resource.unavailable")
            pol = self._policy(c,r,admission_id)
            self._quota(c,r,self._buckets(pol),exclude=(self.skey,r.call_id))
            self.session.dispatch_effect(r.operation_id,epoch=r.epoch,operation_id=uid())
            c.execute("UPDATE f04_call SET state='dispatched' WHERE scope=? AND call_id=?", (self.skey,r.call_id))
            return self._view(self._row(c,r.call_id))

    def _guard_ledger(self,row):
        if not row: reject("effect.not_found")
        ref = {"kind":"task","id":row["task_id"],"scope":self.scope}
        self.session.authorize("gateway.account",subject=ref)
        self.session.get_task(row["task_id"])
        return ref

    def _unknown(self,c,row,observation=None):
        if row["state"]=="dispatched":
            evidence={"reason_code":"effect.unknown"}
            observed=checked_provenance(observation)
            if observed is not None:
                evidence["transport_provenance"]=observed
            self.session.reconcile_effect(row["operation_id"],to_state="UNKNOWN",evidence=evidence,operation_id=uid())
            c.execute("UPDATE f04_call SET state='unknown',reason='effect.unknown' WHERE scope=? AND call_id=?",
                      (self.skey,row["call_id"]))
        elif row["state"]!="unknown":
            reject("effect.not_dispatchable")
        return self._view(self._row(c,row["call_id"]))

    def recover_for_attempt(self, call_id, *, task_id, epoch, attempt_id):
        """Read back a checkpointed model step. Close a PROVEN unsent operation atomically.

        A read of 'absent' alone is racy: a delayed old submitter might reserve just
        after we read. A durable tombstone prevents that physical send forever.
        """
        self.session.require_role("gateway","worker","domain","ledger","operator")
        check_id(call_id)
        with self.session.atomic() as c:
            self.session.assert_attempt(task_id,epoch=epoch,attempt_id=attempt_id)
            self.session.authorize("gateway.recover",subject={"kind":"task","id":task_id,"scope":self.scope})
            row=self._row(c,call_id)
            if row:
                if row["task_id"]!=task_id: reject("scope.denied")
                if row["state"]=="reserved":
                    # Nothing can be dispatched while this transaction holds the write lock.
                    if row["epoch"]==epoch and row["attempt_id"]==attempt_id:
                        self.session.reject_effect(row["operation_id"],epoch=epoch,operation_id=uid(),
                                                   evidence={"reason_code":"model.not_dispatched"})
                        c.execute("UPDATE f04_call SET state='released',reason='model.not_dispatched' WHERE scope=? AND call_id=?",
                                  (self.skey,call_id))
                    else:
                        self._release(c,row,"model.not_dispatched")
                return self._read(self._row(c,call_id))
            old=c.execute("SELECT task_id FROM f04_retired_call WHERE scope=? AND call_id=?",(self.skey,call_id)).fetchone()
            if old and old[0]!=task_id: reject("scope.denied")
            c.execute("INSERT OR IGNORE INTO f04_retired_call VALUES(?,?,?,?)",
                      (self.skey,call_id,task_id,timestamp(self.clock())))
            return {"state":"released","reason_code":"model.not_dispatched"}

    def mark_unknown(self,call_id):
        self.session.require_role("gateway","ledger","operator")
        with self.session.atomic() as c:
            row = self._row(c,call_id); self._guard_ledger(row)
            return self._unknown(c,row)

    def _mark_invocation_unknown(self,r,admission_id,observation):
        # Only the trusted invocation path supplies a bounded diagnostic.
        # A prior sweep/unknown/reconciled row is never rewritten.
        self.session.require_role("gateway","ledger","operator")
        with self.session.atomic() as c:
            row=self._existing(c,r,admission_id)
            self._guard_ledger(row)
            return self._unknown(c,row,observation)

    def unknown_transport(self,call_id, *, task_ref, route, step_id):
        """Exact current scoped UNKNOWN readback, not a release/retry capability."""
        self.session.require_role("gateway","ledger","worker","domain","operator","reader","control")
        with self.session.atomic() as c:
            self.session.authorize("gateway.read",subject=task_ref)
            row=self._row(c,call_id)
            if row is None:
                return None
            self._read(row)
            req=json.loads(row["request"])
            if (req["task_ref"]!=task_ref or req["route_policy_ref"]!=route or req["step_id"]!=step_id
                    or task_ref.get("scope")!=self.scope or row["task_id"]!=task_ref["id"]):
                reject("scope.denied")
            if (req["scope"]!=self.scope or req["call_id"]!=call_id or req["operation_id"]!=row["operation_id"]
                    or req["attempt_id"]!=row["attempt_id"] or req["epoch"]!=row["epoch"]):
                reject("integrity.failed")
            if row["state"]!="unknown":
                return None
            effect=self.session.get_effect(row["operation_id"])
            effect_request={"kind":"model.call","step_id":step_id,
                            "call_id":call_id,"request_digest":row["request_digest"]}
            if (effect["scope"]!=self.scope or effect["task_id"]!=row["task_id"]
                    or effect["effect_id"]!=row["operation_id"] or effect["operation_id"]!=row["operation_id"]
                    or effect["state"]!="UNKNOWN" or effect["attempt_id"]!=row["attempt_id"]
                    or effect["epoch"]!=row["epoch"] or effect["dispatch_count"]!=1
                    or effect["request"]!=effect_request or effect["semantic_fingerprint"]!=content_digest(effect_request)):
                reject("integrity.failed")
            ev=effect.get("evidence")
            if type(ev) is not dict or set(ev)!={"reason_code","transport_provenance"} or ev["reason_code"]!="effect.unknown":
                return None
            return checked_provenance(ev["transport_provenance"])

    def _checked_result(self,row,result):
        if not isinstance(result,ProviderResult):
            reject("schema.invalid")
        obj = asdict(result)
        if obj["provider_receipt_ref"] is None:
            del obj["provider_receipt_ref"]
        for key in ("result_ref","provider_receipt_ref"):
            if key not in obj: continue
            validate_contract("ProtectedRef",obj[key])
            if obj[key]["version"]["entity"]["scope"]!=self.scope or "content_digest" not in obj[key]["version"]:
                reject("scope.denied")
        count(obj["actual_input_tokens"]); count(obj["actual_output_tokens"])
        if _money(obj["actual_cost"])[0] != json.loads(row["request"])["estimated_max_cost"]["currency"]:
            reject("policy.denied")
        return obj

    def _settle(self,c,row,result,*,late):
        obj = self._checked_result(row,result)
        if row["state"]=="settled":
            if json.loads(row["result"])!=obj: reject("operation.key_conflict")
            return self._view(row)
        if row["state"] not in {"dispatched","unknown"}: reject("effect.not_dispatchable")
        proof = {"result_ref":obj["result_ref"],"accounting_digest":content_digest(obj)}
        if late:
            self.session.reconcile_effect(row["operation_id"],to_state="CONFIRMED",evidence=proof,operation_id=uid())
        else:
            self.session.confirm_effect(row["operation_id"],epoch=row["epoch"],operation_id=uid(),evidence=proof)
        c.execute("UPDATE f04_call SET state='settled',result=?,reason=NULL WHERE scope=? AND call_id=?",
                  (dump(obj),self.skey,row["call_id"]))
        return self._view(self._row(c,row["call_id"]))

    def reconcile(self,call_id, *, result: ProviderResult):
        """Separate gateway-ledger authority for a known prior call, even after task revocation."""
        self.session.require_role("ledger","gateway","operator")
        with self.session.atomic() as c:
            row = self._row(c,call_id); self._guard_ledger(row)
            return self._settle(c,row,result,late=True)

    def reconcile_not_applied(self,call_id,*,evidence_ref):
        """Release an ambiguous charge only after configured verifier proves this exact call had no effect."""
        self.session.require_role("ledger","gateway","operator")
        with self.session.atomic() as c:
            row = self._row(c,call_id); self._guard_ledger(row)
            validate_contract("ProtectedRef",evidence_ref)
            if evidence_ref["version"]["entity"]["scope"] != self.scope:
                reject("scope.denied")
            if row["state"]=="released" and row["reason"]=="effect.not_applied":
                return self._read(row)
            if row["state"] not in {"dispatched","unknown"}: reject("effect.not_dispatchable")
            self.session.authorize("gateway.read_proof",subject=evidence_ref["version"]["entity"])
            try:
                proven = (evidence_ref.get("available_until","~") > timestamp(self.clock())
                          and self.verify_not_applied is not None
                          and self.verify_not_applied(self._view(row),deepcopy(evidence_ref)) is True)
            except Exception:
                proven = False
            if not proven: reject("effect.unknown")
            self.session.reconcile_effect(row["operation_id"],to_state="REJECTED",evidence={"receipt_ref":evidence_ref},operation_id=uid())
            c.execute("UPDATE f04_call SET state='released',reason='effect.not_applied' WHERE scope=? AND call_id=?",
                      (self.skey,call_id))
            return self._view(self._row(c,call_id))

    def _release(self,c,row,reason):
        if row["state"]!="reserved":
            return  # definitely not sent only BEFORE handoff
        self.session.reconcile_effect(row["operation_id"],to_state="REJECTED",evidence={"reason_code":reason},operation_id=uid())
        c.execute("UPDATE f04_call SET state='released',reason=? WHERE scope=? AND call_id=?",
                  (reason,self.skey,row["call_id"]))

    def _release_task(self,c,task_id,reason):
        for row in c.execute("SELECT * FROM f04_call WHERE scope=? AND task_id=? AND state='reserved'",
                             (self.skey,task_id)).fetchall():
            self._release(c,row,reason)

    def sweep(self,task_id=None):
        """Bounded to this scope: expired unsent intents release; dispatched leases become UNKNOWN."""
        self.session.require_role("ledger","gateway","operator")
        with self.session.atomic() as c:
            condition,params = (" AND task_id=?",[task_id]) if task_id is not None else ("",[])
            rows = c.execute("SELECT * FROM f04_call WHERE scope=? AND state IN ('reserved','dispatched')"+condition,
                             [self.skey]+params).fetchall()
            for row in rows:
                ref = self._guard_ledger(row)
                expired = row["lease_expires_at"]<=timestamp(self.clock())
                task = self.session.get_task(ref["id"])
                fenced = task["current_epoch"]!=row["epoch"] or task["active_attempt_id"]!=row["attempt_id"]
                if row["state"]=="reserved" and (expired or fenced):
                    self._release(c,row,"executor.stale_epoch" if fenced else "resource.unavailable")
                elif row["state"]=="dispatched" and expired:
                    self._unknown(c,row)

    def invoke(self,r: ModelRequest, *, admission_id):
        r = deepcopy(r)  # Freeze caller-owned mutable refs for the full handoff operation.
        entry = self.reserve(r,admission_id=admission_id)
        if entry["state"]=="settled": return entry
        if entry["state"]=="released": reject(entry.get("reason_code","resource.unavailable"))
        if entry["state"]!="reserved": reject("effect.unknown")
        # A copied request is sent only after the durable marker. A competing caller/replay never sends.
        try:
            self.dispatch(r,admission_id=admission_id)
        except ControlError as exc:
            if exc.code=="effect.not_dispatchable":
                settled = self.get(r.call_id)
                if settled is not None and settled["state"]=="settled":
                    return settled
            # Losing authorization for a prepared intent never releases a concurrent handoff.
            if exc.code in {"policy.denied","resource.quota_exhausted","resource.unavailable","input.expired"}:
                with self.session.atomic() as c:
                    row = self._existing(c,r,admission_id)
                    if row and row["state"]=="reserved":
                        self.session.reject_effect(r.operation_id,epoch=r.epoch,operation_id=uid(),
                                                   evidence={"reason_code":exc.code})
                        c.execute("UPDATE f04_call SET state='released',reason=? WHERE scope=? AND call_id=?",
                                  (exc.code,self.skey,r.call_id))
            raise
        returned=False
        try:
            result = self.providers[entry["provider_resource_key"]](r)
            returned=True
            with self.session.atomic() as c:
                row = self._row(c,r.call_id); self._guard_ledger(row)
                return self._settle(c,row,result,late=False)
        except Exception as exc:
            # A timeout, malformed receipt, or revoked epoch cannot prove nonexecution.
            # Closed diagnostics only from the trusted adapter or observed settlement failure.
            try:
                observed=(provenance("gateway_settlement","ledger_unconfirmed") if returned else
                          checked_provenance(exc.observation) if isinstance(exc,TransportUnknown) else None)
                self._mark_invocation_unknown(r,admission_id,observed)
            except Exception:
                # Optional diagnosis must not interfere with the existing conservative mark.
                try:
                    self.mark_unknown(entry["call_id"])
                except Exception:
                    # DISPATCHED is conservative if accounting is temporarily unavailable.
                    pass
            raise ControlError("effect.unknown") from None
