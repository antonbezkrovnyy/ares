"""K17 owner-approved public documentation. ONLY local scripted peer, no network.
Exact scope/task/route grant, bounded non-model reservation, immutable local
response and K01 owner evidence, separate model-read approval. Reconstructed.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict,dataclass
from hashlib import sha256
from ipaddress import ip_address
import json,os,re,sqlite3,stat
from pathlib import Path
from threading import RLock,local
from time import monotonic
from urllib.parse import urlsplit
from .contracts import canonical_json,content_digest,validate_contract
from ._f04 import timestamp,check_time,ControlError
from .state import StateSession,StateError
from .knowledge_registry import KnowledgeSession,KnowledgeError
from .research_material import ResearchMaterial,MAX_OBSERVATION_BYTES
from .engine_types import EngineError
QUERY_TYPES=("message_id","field_identifier","product_feature","version_reference")
_MAX_DOCS=8;_MAX_BYTES=32*1024;_MIME="text/plain; charset=utf-8"
_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\Z");_DIGEST=re.compile(r"[a-f0-9]{64}\Z")
_HOST=re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\Z")
_PATH=re.compile(r"/[A-Za-z0-9._~/-]{1,400}\Z")
_SCHEMA="""
CREATE TABLE k17_grant(scope TEXT NOT NULL,task TEXT NOT NULL,content TEXT NOT NULL,digest TEXT NOT NULL,active INTEGER NOT NULL,PRIMARY KEY(scope,task));
CREATE TABLE k17_fetch(scope TEXT NOT NULL,task TEXT NOT NULL,slot INTEGER NOT NULL,request_digest TEXT NOT NULL,state TEXT NOT NULL,
 reason TEXT,observed_bytes INTEGER,payload TEXT,payload_digest TEXT,evidence_ref TEXT,approval TEXT,approval_digest TEXT,
 read_active INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(scope,task,slot),FOREIGN KEY(scope,task) REFERENCES k17_grant(scope,task));
CREATE TABLE k17_tool_operation(scope TEXT NOT NULL,task TEXT NOT NULL,binding TEXT NOT NULL,operation TEXT NOT NULL,
 invocation TEXT NOT NULL,request_digest TEXT NOT NULL,result TEXT NOT NULL,result_digest TEXT NOT NULL,
 PRIMARY KEY(scope,task,binding,operation),UNIQUE(scope,task,binding,invocation));
CREATE TABLE k17_tool_slot(scope TEXT NOT NULL,task TEXT NOT NULL,binding TEXT NOT NULL,slot INTEGER NOT NULL,approval_digest TEXT NOT NULL,
 PRIMARY KEY(scope,task,binding,slot));
"""
class ReferenceError(ValueError):pass
def _need(ok,reason="reference.denied"):
    if not ok:raise ReferenceError(reason)
def _text(v):return canonical_json(v).decode()
def _digest(v):return content_digest(v)
def _match(p,v):return type(v) is str and p.fullmatch(v) is not None
def _num(v,a,b):return type(v) is int and a<=v<=b
def _decode(v,digest=None):
    try:
        r=json.loads(v);_need(type(r) is dict and _text(r)==v and (digest is None or _digest(r)==digest),"reference.corrupt");return r
    except Exception:raise ReferenceError("reference.corrupt") from None
def _host(v):
    _need(_match(_HOST,v) and not v.endswith((".local",".internal",".localhost")),"reference.config")
    try:ip_address(v)
    except ValueError:return v
    raise ReferenceError("reference.config")
def _url(v):
    try:
        _need(type(v) is str and len(v)<=512 and v.isascii(),"reference.config");u=urlsplit(v);h=_host(u.hostname)
        _need(u.scheme=="https" and u.netloc==h and _match(_PATH,u.path) and not u.query and not u.fragment
              and all(x not in ("","..",".") for x in u.path[1:].split("/")) and v=="https://"+h+u.path,"reference.config");return h
    except ReferenceError:raise
    except Exception:raise ReferenceError("reference.config") from None
@dataclass(frozen=True)
class OfficialDocument:
    vendor:str;product:str;version:str;query_type:str;public_identifier:str;url:str;expected_body_sha256:str|None=None
    def __post_init__(self):
        _need(all(_match(_ID,x) for x in (self.vendor,self.product,self.version,self.public_identifier)) and self.query_type in QUERY_TYPES and
              (self.expected_body_sha256 is None or _match(_DIGEST,self.expected_body_sha256)),"reference.config");_url(self.url)
@dataclass(frozen=True)
class ReferenceCatalog:
    documents:tuple[OfficialDocument,...];allowed_origins:tuple[str,...]
    def __post_init__(self):
        _need(type(self.documents) is tuple and 1<=len(self.documents)<=_MAX_DOCS and type(self.allowed_origins) is tuple and 1<=len(self.allowed_origins)<=_MAX_DOCS
              and all(type(d) is OfficialDocument for d in self.documents) and all(type(h) is str for h in self.allowed_origins)
              and len(set(self.allowed_origins))==len(self.allowed_origins) and len({d.url for d in self.documents})==len(self.documents),"reference.config")
        _need(all(_host(h) for h in self.allowed_origins) and all(_url(d.url) in self.allowed_origins for d in self.documents),"reference.config")
@dataclass(frozen=True)
class ReferenceBudget:
    max_requests:int;max_response_bytes:int;max_total_reserved_bytes:int;timeout_seconds:int
    def __post_init__(self):
        _need(_num(self.max_requests,1,_MAX_DOCS) and _num(self.max_response_bytes,1,_MAX_BYTES)
              and _num(self.max_total_reserved_bytes,self.max_response_bytes,_MAX_BYTES*_MAX_DOCS) and _num(self.timeout_seconds,1,30),"reference.config")
@dataclass(frozen=True)
class ScriptedResponse:
    status:int;final_url:str;content_type:str;body:bytes
class ScriptedReferencePeer:
    """No socket or network adapter exists here."""
    def __init__(self,responses):
        _need(type(responses) is dict and len(responses)<=_MAX_DOCS,"reference.config");self._responses=dict(responses);self.requests=[]
        for k,v in responses.items():_url(k);_need(type(v) is ScriptedResponse or v=="unknown","reference.config")
    def fetch(self,url,*,max_bytes,timeout_seconds):
        self.requests.append({"url":url,"max_bytes":max_bytes,"timeout_seconds":timeout_seconds})
        r=self._responses.get(url)
        if r is None or r=="unknown":raise ReferenceError("reference.outcome_unknown")
        return r

class ReferenceJournal:
    def __init__(self,path):
        _need(str(path)!=":memory:","reference.storage")
        try:
            p=Path(path);parent=p.parent.stat()
            _need(os.name!="posix" or parent.st_uid==os.getuid() and not parent.st_mode&0o077,"reference.storage")
            fd=os.open(p,os.O_RDWR|os.O_CREAT|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0),0o600)
            try:
                info=os.fstat(fd);_need(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and (os.name!="posix" or info.st_uid==os.getuid() and not info.st_mode&0o077),"reference.storage")
            finally:os.close(fd)
            self.db=sqlite3.connect(str(p),isolation_level=None,check_same_thread=False,timeout=15);self.db.row_factory=sqlite3.Row;self.lock=RLock();self.local=local()
            self.db.execute("PRAGMA foreign_keys=ON");self.db.execute("PRAGMA synchronous=FULL")
            with self.tx(write=True) as db:
                tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not tables:
                    for stmt in _SCHEMA.split(";"):
                        if stmt.strip():db.execute(stmt)
                    db.execute("CREATE TABLE k17_schema(version INTEGER PRIMARY KEY,digest TEXT NOT NULL)")
                    db.execute("INSERT INTO k17_schema VALUES(1,?)",(_digest({"schema":_SCHEMA}),))
                else:_need(tables=={"k17_schema","k17_grant","k17_fetch","k17_tool_operation","k17_tool_slot"} and
                    [tuple(r) for r in db.execute("SELECT version,digest FROM k17_schema")]==[(1,_digest({"schema":_SCHEMA}))],"reference.storage")
        except (OSError,sqlite3.Error,ReferenceError):
            if hasattr(self,"db"):self.db.close()
            raise ReferenceError("reference.storage") from None
    @contextmanager
    def tx(self,*,write=False):
        if getattr(self.local,"active",False):
            _need(not write,"reference.storage");yield self.db;return
        with self.lock:
            try:
                self.db.execute("BEGIN IMMEDIATE" if write else "BEGIN");self.local.active=True
                try:yield self.db;self.db.commit()
                except BaseException:self.db.rollback();raise
                finally:self.local.active=False
            except sqlite3.Error:raise ReferenceError("reference.storage") from None
    def close(self):
        with self.lock:self.db.close()

class ReferenceGateway:
    def __init__(self,session,scheduler,material,registry,journal,catalog,budget,peer,*,admission_id,route_ref,authorize_egress,authorize_disclosure):
        _need(isinstance(session,StateSession) and scheduler.session is session and isinstance(material,ResearchMaterial) and isinstance(registry,KnowledgeSession)
              and isinstance(journal,ReferenceJournal) and type(catalog) is ReferenceCatalog and type(budget) is ReferenceBudget and
              type(peer) is ScriptedReferencePeer and callable(authorize_egress) and callable(authorize_disclosure),"reference.config")
        self.session,self.scheduler,self.material,self.registry,self.journal=session,scheduler,material,registry,journal
        self.catalog,self.budget,self.peer=catalog,budget,peer;self.egress_policy,self.disclosure_policy=authorize_egress,authorize_disclosure
        self.admission=scheduler.get(admission_id);self.task=self.admission["task_ref"];self.route=validate_contract("PolicyRef",route_ref)
        self.scope,self.key=session.scope,session.scope_key
        _need(self.task["scope"]==self.scope==material.scope==registry.scope==self.route["entity"]["scope"])
        self.owner=session.get_task(self.task["id"])["owner_domain"];_need(registry.domain==self.owner and self.owner in ("parser","normalization","taxonomy"))
        self.config=self._configuration();self._live()
    def _configuration(self):
        return {"task":deepcopy(self.task),"route":deepcopy(self.route),"owner_domain":self.owner,"admission_id":self.admission["admission_id"],
                "attempt_id":self.admission["attempt_id"],"epoch":self.admission["epoch"],
                "catalog":{"documents":[asdict(d) for d in self.catalog.documents],"allowed_origins":list(self.catalog.allowed_origins)},
                "budget":asdict(self.budget),"transport":"scripted_fixture"}
    def _live(self):
        try:
            _need(self.config==self._configuration());a=self.admission
            self.scheduler.assert_live(a["admission_id"],self.task["id"],a["attempt_id"],a["epoch"])
            self.material.grant(self.task,self.route,self.owner);self.session.authorize("reference.use",subject=self.task)
            with self.session.atomic() as db:
                r=db.execute("SELECT revision,body FROM f04_route WHERE scope=? AND id=?",(self.key,self.route["entity"]["id"])).fetchone()
                _need(r is not None and self.route=={"entity":self.route["entity"],"revision":r[0]});p=json.loads(r[1])
                _need(p["enabled"] is True and p["policy_id"]==self.route["entity"]["id"] and p["owner_domain"]==self.owner
                      and p["allowed_categories"]==["synthetic"] and (p["payer"]!="customer" or p["customer_authorized"] is True))
        except (StateError,ControlError,EngineError,KeyError,ValueError):raise ReferenceError("reference.denied") from None
    def _owner(self,action):
        try:
            self.session.require_role("control","operator");self.session.authorize(action,subject=self.task);_need("owner" in self.registry._roles)
        except (StateError,KnowledgeError):raise ReferenceError("reference.denied") from None
    def _doc(self,s):_need(_num(s,0,len(self.catalog.documents)-1),"reference.slot");return asdict(self.catalog.documents[s])
    def _pin(self,s):return _digest({"config":self.config,"slot":s,"document":self._doc(s)})
    def _clock(self):return timestamp(self.scheduler.clock())
    def _bound(self,db,*,active=True):
        r=db.execute("SELECT * FROM k17_grant WHERE scope=? AND task=?",(self.key,self.task["id"])).fetchone();_need(r is not None)
        g=_decode(r["content"],r["digest"])
        _need(g["config"]==self.config==self._configuration() and g["confirmed_public_catalog"] is True and (not active or r["active"]==1 and g["available_until"]>self._clock()))
        return g
    def _permit(self,db,slot):
        self._live();g=self._bound(db)
        try:ok=self.egress_policy(deepcopy(self.task),deepcopy(self.route),self._pin(slot),_digest(g))
        except Exception:ok=False
        _need(ok is True);return g
    def approve(self,*,confirmed_public_catalog,available_until):
        self._owner("reference.grant");self._live()
        try:_need(confirmed_public_catalog is True and self._clock()<check_time(available_until)<=self.admission["expires_at"])
        except ControlError:raise ReferenceError("reference.denied") from None
        g={"config":deepcopy(self.config),"available_until":available_until,"owner_principal":self.registry._actor,"confirmed_public_catalog":True}
        with self.journal.tx(write=True) as db:
            db.execute("INSERT INTO k17_grant VALUES(?,?,?,?,1) ON CONFLICT(scope,task) DO NOTHING",(self.key,self.task["id"],_text(g),_digest(g)))
            _need(self._bound(db)==g);return {"grant_digest":_digest(g)}
    def revoke(self):
        self._owner("reference.revoke")
        with self.journal.tx(write=True) as db:
            self._bound(db,active=False);db.execute("UPDATE k17_grant SET active=0 WHERE scope=? AND task=?",(self.key,self.task["id"]))
    def _row(self,db,slot):
        self._doc(slot);r=db.execute("SELECT * FROM k17_fetch WHERE scope=? AND task=? AND slot=?",(self.key,self.task["id"],slot)).fetchone()
        if r is not None:_need(r["request_digest"]==self._pin(slot),"reference.corrupt")
        return r
    def _status(self,r):return {"slot":r["slot"],"request_digest":r["request_digest"],"state":r["state"],"reason":r["reason"],
        "observed_body_bytes":r["observed_bytes"],"evidence_ref":_decode(r["evidence_ref"]) if r["evidence_ref"] else None,"model_read_approved":r["read_active"]==1}
    def _mark(self,db,slot,state,reason,observed=None):
        _need(db.execute("UPDATE k17_fetch SET state=?,reason=?,observed_bytes=? WHERE scope=? AND task=? AND slot=? AND state IN ('reserved','dispatching')",
                         (state,reason,observed,self.key,self.task["id"],slot)).rowcount==1,"reference.outcome_unknown")
        return self._status(self._row(db,slot))
    def fetch(self,slot):
        self._owner("reference.fetch");doc=self._doc(slot)
        with self.journal.tx(write=True) as db:
            self._permit(db,slot);r=self._row(db,slot)
            if r is not None:return self._status(r)
            used=db.execute("SELECT COUNT(*) FROM k17_fetch WHERE scope=? AND task=?",(self.key,self.task["id"])).fetchone()[0]
            _need(used<self.budget.max_requests and (used+1)*self.budget.max_response_bytes<=self.budget.max_total_reserved_bytes,"reference.budget_exhausted")
            db.execute("INSERT INTO k17_fetch(scope,task,slot,request_digest,state) VALUES(?,?,?,?,'reserved')",(self.key,self.task["id"],slot,self._pin(slot)))
        try:
            with self.journal.tx(write=True) as db:
                self._permit(db,slot);_need(db.execute("UPDATE k17_fetch SET state='dispatching' WHERE scope=? AND task=? AND slot=? AND state='reserved'",
                    (self.key,self.task["id"],slot)).rowcount==1,"reference.outcome_unknown")
            with self.journal.tx() as db:self._permit(db,slot)
        except ReferenceError:
            with self.journal.tx(write=True) as db:return self._mark(db,slot,"denied","reference.denied")
        start=monotonic()
        try:r=self.peer.fetch(doc["url"],max_bytes=self.budget.max_response_bytes,timeout_seconds=self.budget.timeout_seconds)
        except Exception:
            with self.journal.tx(write=True) as db:return self._mark(db,slot,"unknown","reference.outcome_unknown")
        body=r.body if type(r) is ScriptedResponse and type(r.body) is bytes else None;observed=len(body) if body is not None else None
        reason=None;excerpt=None
        if monotonic()-start>self.budget.timeout_seconds:reason="reference.deadline"
        elif type(r) is not ScriptedResponse or type(r.status) is not int or r.status!=200 or r.final_url!=doc["url"] or r.content_type!=_MIME:reason="reference.response_rejected"
        elif body is None or not 0<len(body)<=self.budget.max_response_bytes:reason="reference.response_limit"
        else:
            try:
                excerpt=body.decode("utf-8","strict")
                if not excerpt.strip() or any(not (c.isprintable() or c in "\n\t") for c in excerpt):reason="reference.response_rejected"
            except UnicodeError:reason="reference.response_rejected"
            if doc["expected_body_sha256"] is not None and sha256(body).hexdigest()!=doc["expected_body_sha256"]:reason="reference.response_digest"
        with self.journal.tx(write=True) as db:
            if reason:return self._mark(db,slot,"rejected",reason,observed)
            p={"schema":"ares.vendor.reference/1","document":doc,"request_digest":self._pin(slot),"retrieved_at":self._clock(),
               "content_type":_MIME,"body_sha256":sha256(body).hexdigest(),"body_bytes":observed,"excerpt":excerpt,
               "transport":"scripted_fixture","live_vendor_verified":False,"applicability_proven":False}
            _need(db.execute("UPDATE k17_fetch SET state='received',observed_bytes=?,payload=?,payload_digest=? WHERE scope=? AND task=? AND slot=? AND state='dispatching'",
                             (observed,_text(p),_digest(p),self.key,self.task["id"],slot)).rowcount==1,"reference.outcome_unknown")
        return self.reconcile(slot)
    def _verified_payload(self,r):
        p=_decode(r["payload"],r["payload_digest"]);slot=r["slot"]
        try:
            body=p["excerpt"].encode("utf-8")
            _need(p["schema"]=="ares.vendor.reference/1" and p["document"]==self._doc(slot) and p["request_digest"]==self._pin(slot)
                  and p["transport"]=="scripted_fixture" and p["content_type"]==_MIME and p["live_vendor_verified"] is False and p["applicability_proven"] is False
                  and 0<len(body)<=self.budget.max_response_bytes and len(body)==p["body_bytes"]==r["observed_bytes"] and sha256(body).hexdigest()==p["body_sha256"]
                  and (p["document"]["expected_body_sha256"] is None or p["document"]["expected_body_sha256"]==p["body_sha256"]),"reference.corrupt")
        except (TypeError,KeyError,UnicodeError):raise ReferenceError("reference.corrupt") from None
        return p
    def reconcile(self,slot):
        self._owner("reference.reconcile")
        with self.journal.tx(write=True) as db:
            self._bound(db,active=False);r=self._row(db,slot);_need(r is not None,"reference.slot")
            if r["state"]!="received":return self._status(r)
            p=self._verified_payload(r);eid="vendor-reference."+self._pin(slot)
            try:ref=self.registry.record_evidence(eid,kind="research",content=p,operation_id="freeze."+eid)
            except KnowledgeError:raise ReferenceError("reference.evidence_unavailable") from None
            _need(ref["scope"]==self.scope and ref["domain"]==self.owner,"reference.corrupt")
            db.execute("UPDATE k17_fetch SET state='settled',evidence_ref=? WHERE scope=? AND task=? AND slot=? AND state='received'",(_text(ref),self.key,self.task["id"],slot))
            return self._status(self._row(db,slot))
    def _payload(self,r):
        _need(r is not None and r["state"]=="settled" and r["evidence_ref"],"reference.not_available")
        p=self._verified_payload(r);ref=_decode(r["evidence_ref"])
        try:_need(self.registry.read_evidence(ref)=={"ref":ref,"content":p},"reference.corrupt")
        except KnowledgeError:raise ReferenceError("reference.evidence_unavailable") from None
        return ref,p
    def review_material(self,slot):
        self._owner("reference.review")
        with self.journal.tx() as db:
            self._bound(db,active=False);r,p=self._payload(self._row(db,slot));return {"evidence_ref":r,"document":p}
    def _disclosure(self,ref,slot):
        self._live()
        try:ok=self.disclosure_policy(deepcopy(self.task),deepcopy(self.route),self._pin(slot),deepcopy(ref))
        except Exception:ok=False
        _need(ok is True)
    def _projection(self,p):
        d=p["document"]
        return {**{k:d[k] for k in ("vendor","product","version","query_type","public_identifier","url")},
                "body_sha256":p["body_sha256"],"retrieved_at":p["retrieved_at"],"transport":"scripted_fixture",
                "live_vendor_verified":False,"applicability_proven":False}
    def approve_model_read(self,slot,*,evidence_ref,confirmed_public_excerpt):
        self._owner("reference.review");_need(confirmed_public_excerpt is True)
        with self.journal.tx(write=True) as db:
            self._bound(db);r=self._row(db,slot);ref,p=self._payload(r);_need(ref==evidence_ref);self._disclosure(ref,slot)
            _need(len(canonical_json({"source":self._projection(p),"excerpt":p["excerpt"]}))<=MAX_OBSERVATION_BYTES,"reference.model_material_limit")
            a={"request_digest":self._pin(slot),"evidence_ref":ref,"payload_digest":_digest(p),"task":self.task,"route":self.route,"reviewer":self.registry._actor}
            if r["approval"] is None:db.execute("UPDATE k17_fetch SET approval=?,approval_digest=?,read_active=1 WHERE scope=? AND task=? AND slot=?",(_text(a),_digest(a),self.key,self.task["id"],slot))
            else:_need(r["read_active"]==1 and _decode(r["approval"],r["approval_digest"])==a)
            return {"slot":slot,"evidence_ref":ref,"approval_digest":_digest(a)}
    def revoke_model_read(self,slot):
        self._owner("reference.revoke")
        with self.journal.tx(write=True) as db:
            self._bound(db,active=False);r=self._row(db,slot);_need(r is not None and r["approval"] is not None,"reference.not_available")
            db.execute("UPDATE k17_fetch SET read_active=0 WHERE scope=? AND task=? AND slot=?",(self.key,self.task["id"],slot))
    def _readback(self,db,slot):
        self._bound(db);self._live();r=self._row(db,slot);_need(r is not None and r["state"]=="settled" and r["read_active"]==1,"reference.not_available")
        a=_decode(r["approval"],r["approval_digest"]);ref=_decode(r["evidence_ref"])
        _need(a["task"]==self.task and a["route"]==self.route and a["evidence_ref"]==ref and a["request_digest"]==self._pin(slot),"reference.corrupt")
        self._disclosure(ref,slot);actual,p=self._payload(r);_need(actual==ref and a["payload_digest"]==_digest(p),"reference.corrupt")
        self._disclosure(ref,slot)
        return {"slot":slot,"evidence_ref":ref,"approval_digest":r["approval_digest"],"provenance":self._projection(p),"excerpt":p["excerpt"]}
    def readback(self,slot):
        with self.journal.tx() as db:return self._readback(db,slot)
    def usage(self):
        self._owner("reference.accounting")
        with self.journal.tx() as db:
            self._bound(db,active=False);rows=db.execute("SELECT state,observed_bytes FROM k17_fetch WHERE scope=? AND task=?",(self.key,self.task["id"])).fetchall()
            unknown=sum(r["state"] in ("reserved","dispatching","unknown") for r in rows)
            measured=sum(r["observed_bytes"] for r in rows if r["observed_bytes"] is not None)
            known=sum(r["state"] in ("received","settled","rejected") for r in rows)
            missing=sum(r["state"] in ("received","settled","rejected") and r["observed_bytes"] is None for r in rows)
            return {"request_reservations":len(rows),"known_responses":known,"reserved_bytes":len(rows)*self.budget.max_response_bytes,
                    "known_observed_body_bytes":measured,"confirmed_total_body_bytes":None if unknown or missing else measured,
                    "unknown_or_pending_reservations":unknown,
                    "response_overrun_count":sum(r["observed_bytes"] is not None and r["observed_bytes"]>self.budget.max_response_bytes for r in rows),
                    "model_calls":0,"transport":"scripted_fixture","billing":"not_a_model_or_paid_connector"}
