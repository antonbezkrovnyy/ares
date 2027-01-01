"""K15 local deterministic knowledge review and owner-approved research summaries.
Private append-only advisory records; no model, publication, delete or activation.
Reconstructed after executor loss from the tested K15 design/API.
"""
from contextlib import contextmanager
from datetime import datetime,timezone
from pathlib import Path
import json,os,re,sqlite3,stat,unicodedata
from threading import RLock
from .contracts import canonical_json,content_digest
from .domains.rules import TYPES
from .knowledge_registry import KnowledgeSession,KnowledgeError

_ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_DIGEST=re.compile(r"[0-9a-f]{64}\Z")
_TAG=re.compile(r"[a-z0-9][a-z0-9_.:-]{0,63}\Z")
_VERSION=re.compile(r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\Z")
_DOMAINS={"parser","normalization","taxonomy"};_KINDS={"scan","finding","recommendation","summary"}
_RELEASE_KINDS={"rule","component","dictionary","capability"}
_OWNER={"owner"};_RESEARCH={"owner","researcher"};_READ={"owner","researcher","auditor","publisher","reader"}
_MAX_RELEASES=512;_MAX_FINDINGS=1024;_MAX_ROWS=1024;_MAX_DOC=256*1024;_MAX_MATERIAL_BYTES=8*1024*1024
_MAX_REFS=32;_MAX_AUDIENCE=32;_MAX_INT=(1<<53)-1
_SCHEMA="""
CREATE TABLE k15_documents(
  scope TEXT NOT NULL, domain TEXT NOT NULL, kind TEXT NOT NULL, digest TEXT NOT NULL,
  body TEXT NOT NULL, PRIMARY KEY(scope,domain,kind,digest)
);
CREATE TABLE k15_decisions(
  scope TEXT NOT NULL, domain TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL,
  revision INTEGER NOT NULL, digest TEXT NOT NULL, decision TEXT NOT NULL, body TEXT NOT NULL,
  PRIMARY KEY(scope,domain,kind,target,revision), UNIQUE(scope,domain,digest),
  FOREIGN KEY(scope,domain,kind,target) REFERENCES k15_documents(scope,domain,kind,digest)
);
CREATE TABLE k15_operations(
  scope TEXT NOT NULL, domain TEXT NOT NULL, operation_id TEXT NOT NULL, actor TEXT NOT NULL,
  fingerprint TEXT NOT NULL, result TEXT NOT NULL, PRIMARY KEY(scope,domain,operation_id)
);
CREATE TABLE k15_audience(
  scope TEXT NOT NULL, domain TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind='summary'),
  digest TEXT NOT NULL, principal TEXT NOT NULL, PRIMARY KEY(scope,domain,digest,principal),
  FOREIGN KEY(scope,domain,kind,digest) REFERENCES k15_documents(scope,domain,kind,digest)
);
"""

class MaintenanceError(ValueError): pass
def _need(ok,reason="maintenance.invalid"):
    if not ok:raise MaintenanceError(reason)
def _match(p,v):return type(v) is str and p.fullmatch(v) is not None
def _integer(v,a,b):return type(v) is int and a<=v<=b
def _json(v):
    try:
        raw=canonical_json(v);_need(len(raw)<=_MAX_DOC,"maintenance.limit");return raw.decode()
    except MaintenanceError:raise
    except Exception:raise MaintenanceError("maintenance.invalid") from None
def _copy(v):return json.loads(_json(v))
def _decode(v):
    try:
        d=json.loads(v);_need(type(d) is dict and _json(d)==v,"maintenance.corrupt");return d
    except Exception:raise MaintenanceError("maintenance.corrupt") from None
def _digest(v):return content_digest(v)
def _words(v):return set(re.findall(r"[^\W_]+",unicodedata.normalize("NFKC",v).casefold()))
def _text(v,maxlen):
    _need(type(v) is str and 1<=len(v)<=maxlen and v==v.strip() and all(ch.isprintable() for ch in v)
          and not re.search(r"(?i)(https?://|bearer\s|api[_ -]?key\s*[:=]|-----begin|\x60{3})",v),"maintenance.summary_text")
    return v
def _family(r):return r["domain"],r["kind"],r["id"]
def _unique_refs(refs):return sorted({_json(r):r for r in refs}.values(),key=_json)
def _behavior(e):
    b=e["content"]
    if e["ref"]["kind"]=="rule":b={k:v for k,v in b.items() if k not in ("id","version")}
    return _digest({"kind":e["ref"]["kind"],"body":b,"dependencies":e["dependencies"]})
def _selector(e):
    r,b=e["ref"],e["content"]
    if r["kind"]!="rule":return None
    if r["domain"]=="parser":
        x={k:b[k] for k in ("source","codec","discriminators")}
        if b["codec"]=="ordered-kv":x["keys"]=[[c["key"],c["required"]] for c in b["captures"]]
        elif b["codec"]=="literal-template":x["template"]=b["template"]
        return _digest(x)
    if r["domain"]=="taxonomy":return _digest({"normalization":b["normalization"],"condition":b["condition"]})
    return None
def _field_contracts(e):
    if (e["ref"]["kind"],e["ref"]["domain"])!=("rule","normalization"):return
    for f in e["content"]["fields"]:
        yield _digest({"parser":e["content"]["parser"],"field":f["name"]}),_digest({"type":TYPES[f["operation"]],"unit":f["unit"]})


class KnowledgeMaintenance:
    """Trusted server binds existing K01 identity and an independent advisory policy."""
    def __init__(self,registry,path,*,policy,now=None):
        _need(callable(policy) and callable(getattr(registry,"session",None)),"maintenance.policy_required")
        self._registry,self._policy,self._lock=registry,policy,RLock()
        self._now=now or (lambda:datetime.now(timezone.utc));_need(callable(self._now))
        if str(path)!=":memory:":
            try:
                p=Path(path);parent=p.parent.stat()
                _need(stat.S_ISDIR(parent.st_mode) and (os.name=="nt" or parent.st_uid==os.getuid() and not parent.st_mode&0o077),"maintenance.storage_unsafe")
                fd=os.open(p,os.O_RDWR|os.O_CREAT|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0),0o600)
                try:
                    i=os.fstat(fd);_need(stat.S_ISREG(i.st_mode) and i.st_nlink==1 and
                     (os.name=="nt" or i.st_uid==os.getuid() and not i.st_mode&0o077),"maintenance.storage_unsafe")
                finally:os.close(fd)
            except OSError:raise MaintenanceError("maintenance.storage_unsafe") from None
        try:
            self._db=sqlite3.connect(str(path),timeout=15,isolation_level=None,check_same_thread=False)
            self._db.execute("PRAGMA foreign_keys=ON");self._db.execute("PRAGMA synchronous=FULL")
            with self._tx(write=True) as db:
                tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not tables:
                    for stmt in _SCHEMA.split(";"):
                        if stmt.strip():db.execute(stmt)
                    db.execute("CREATE TABLE k15_schema(version INTEGER PRIMARY KEY,digest TEXT NOT NULL)")
                    db.execute("INSERT INTO k15_schema VALUES(1,?)",(_digest({"schema":_SCHEMA}),))
                else:
                    _need(tables=={"k15_schema","k15_documents","k15_decisions","k15_operations","k15_audience"} and
                          db.execute("SELECT version,digest FROM k15_schema").fetchall()==[(1,_digest({"schema":_SCHEMA}))],"maintenance.schema")
        except (sqlite3.Error,MaintenanceError):
            if hasattr(self,"_db"):self._db.close()
            raise MaintenanceError("maintenance.storage_unavailable") from None
    @contextmanager
    def _tx(self,*,write=False):
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                try:yield self._db;self._db.commit()
                except BaseException:self._db.rollback();raise
            except sqlite3.Error:raise MaintenanceError("maintenance.storage_unavailable") from None
    def close(self):
        with self._lock:self._db.close()
    def session(self,scope,principal_id,*,roles=("reader",),domain):
        return MaintenanceSession(self,self._registry.session(scope,principal_id,roles=roles,domain=domain))


class MaintenanceSession:
    def __init__(self,store,knowledge):
        _need(isinstance(knowledge,KnowledgeSession) and knowledge._registry is store._registry and knowledge.domain in _DOMAINS,"maintenance.denied")
        self._store,self._knowledge=store,knowledge
        self._actor,self._roles=knowledge._actor,knowledge._roles
        self._scope,self._domain=_json(knowledge.scope),knowledge.domain
    def _auth(self,action,target,roles):
        _need(bool(self._roles&roles),"maintenance.denied")
        p={"scope":self._knowledge.scope,"domain":self._domain,"principal_id":self._actor,"roles":sorted(self._roles)}
        try:ok=self._store._policy(p,action,_copy(target) if target is not None else None)
        except Exception:ok=False
        _need(ok is True,"maintenance.denied")
    def _ref(self,kind,digest):return {"scope":self._knowledge.scope,"domain":self._domain,"kind":kind,"digest":digest}
    def _check(self,ref,kind):
        _need(type(ref) is dict and set(ref)=={"scope","domain","kind","digest"} and ref["kind"]==kind and kind in _KINDS and _match(_DIGEST,ref["digest"]))
        _need(ref["scope"]==self._knowledge.scope and ref["domain"]==self._domain,"maintenance.denied");return _copy(ref)
    def _body(self,kind,**values):return {"schema":"ares.knowledge."+kind+"/1","scope":self._knowledge.scope,"domain":self._domain,**values}
    def _put(self,db,kind,body):
        encoded=_json(body);digest=_digest(body);ref=self._ref(kind,digest)
        db.execute("INSERT INTO k15_documents VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING",(self._scope,self._domain,kind,digest,encoded))
        _need(self._get(db,ref)==body,"maintenance.corrupt");return ref
    def _get(self,db,ref):
        row=db.execute("SELECT body FROM k15_documents WHERE scope=? AND domain=? AND kind=? AND digest=?",
                       (self._scope,self._domain,ref["kind"],ref["digest"])).fetchone()
        _need(row is not None,"maintenance.not_found");body=_decode(row[0])
        _need(_digest(body)==ref["digest"] and body["scope"]==ref["scope"] and body["domain"]==ref["domain"] and
              body["schema"]=="ares.knowledge."+ref["kind"]+"/1","maintenance.corrupt")
        return body
    def _op(self,db,op,request):
        _need(_match(_ID,op));fp=_digest(request)
        row=db.execute("SELECT actor,fingerprint,result FROM k15_operations WHERE scope=? AND domain=? AND operation_id=?",
                       (self._scope,self._domain,op)).fetchone()
        if row:
            _need(row[0]==self._actor,"maintenance.denied");_need(row[1]==fp,"maintenance.operation_conflict")
            return _decode(row[2]),fp
        return None,fp
    def _record(self,db,op,fp,result):
        db.execute("INSERT INTO k15_operations VALUES(?,?,?,?,?,?)",(self._scope,self._domain,op,self._actor,fp,_json(result)))
        return result
    def _latest(self,db,ref):
        row=db.execute("SELECT revision,digest,decision,body FROM k15_decisions WHERE scope=? AND domain=? AND kind=? AND target=? ORDER BY revision DESC LIMIT 1",
                       (self._scope,self._domain,ref["kind"],ref["digest"])).fetchone()
        if row is None:return None
        b=_decode(row[3]);_need(_digest(b)==row[1] and b["revision"]==row[0] and b["decision"]==row[2] and b["target"]==ref,"maintenance.corrupt")
        return {"digest":row[1],**b}
    def _decide(self,db,ref,decision,expected_revision):
        p=self._latest(db,ref);rev=p["revision"] if p else 0
        _need(_integer(expected_revision,0,_MAX_INT-1) and rev==expected_revision,"maintenance.review_conflict")
        body=self._body("decision",target=ref,revision=rev+1,previous=p["digest"] if p else None,decision=decision,reviewer=self._actor)
        d=_digest(body)
        db.execute("INSERT INTO k15_decisions VALUES(?,?,?,?,?,?,?,?)",(self._scope,self._domain,ref["kind"],ref["digest"],rev+1,d,decision,_json(body)))
        return {"digest":d,**body}
    def _references(self,refs,*,evidence=()):
        try:
            for r in refs:self._knowledge.get_metadata(r)
            for r in evidence:self._knowledge.evidence_metadata(r)
        except KnowledgeError:raise MaintenanceError("maintenance.reference_unavailable") from None
    def _currentness(self,refs):
        try:return "current" if all(self._knowledge.head(r["kind"],r["id"],domain=r["domain"])==r for r in refs) else "historical"
        except KnowledgeError:return "unknown"
    def _inventory(self,max_releases):
        k=self._knowledge;through=k.snapshot();after=0;entries=[]
        while True:
            page=k.list_published(after=after,through=through,limit=min(128,max_releases+1-len(entries)))
            if not page:break
            entries.extend(page);after=page[-1]["ordinal"]
            if len(entries)>max_releases:return through,[],[],"maintenance.scan_limit"
        heads={_family(e["ref"]):e for e in entries};visible=[]
        for family,e in sorted(heads.items()):
            try:
                if k.head(e["ref"]["kind"],e["ref"]["id"],domain=e["ref"]["domain"])==e["ref"]:visible.append(e)
            except KnowledgeError as ex:
                if ex.code!="knowledge.denied":raise
        own=[];size=0
        for e in visible:
            if e["ref"]["domain"]!=self._domain:continue
            try:material=k.read(e["ref"])
            except KnowledgeError as ex:
                if ex.code=="knowledge.denied":return through,[],[],"maintenance.material_unavailable"
                raise
            size+=len(canonical_json(material))
            if size>_MAX_MATERIAL_BYTES:return through,[],[],"maintenance.material_limit"
            own.append(material)
        if k.snapshot()!=through:return through,[],[],"maintenance.inventory_changed"
        return through,entries,(visible,own),None
    def _now(self):
        try:v=self._store._now()
        except Exception:raise MaintenanceError("maintenance.clock") from None
        _need(isinstance(v,datetime) and v.tzinfo is not None and v.utcoffset() is not None,"maintenance.clock")
        return v.astimezone(timezone.utc)
    def review_due(self,previous_scan,*,min_new_releases,max_age_seconds):
        self._auth("scan.run",None,_RESEARCH)
        _need(_integer(min_new_releases,1,_MAX_INT) and _integer(max_age_seconds,1,_MAX_INT))
        if previous_scan is None:return {"due":True,"reason":"never_reviewed","scope_release_ordinal_delta":None,"age_seconds":None}
        p=self.read_scan(previous_scan)
        if p["status"]!="reviewed":return {"due":True,"reason":"previous_incomplete","scope_release_ordinal_delta":None,"age_seconds":None}
        delta=self._knowledge.snapshot()-p["through"];age=int((self._now()-datetime.fromisoformat(p["reviewed_at"])).total_seconds())
        _need(delta>=0,"maintenance.registry_changed")
        reason="clock_regression" if age<0 else "release_volume" if delta>=min_new_releases else "age" if age>=max_age_seconds else None
        return {"due":reason is not None,"reason":reason,"scope_release_ordinal_delta":delta,"age_seconds":age}
    def scan(self,*,operation_id,max_releases=256):
        self._auth("scan.run",None,_RESEARCH);_need(_integer(max_releases,1,_MAX_RELEASES));req={"action":"scan","max_releases":max_releases}
        with self._store._tx() as db:
            prior,_=self._op(db,operation_id,req)
            if prior is not None:self._authorize_scan(db,prior);return prior
        try:through,entries,views,reason=self._inventory(max_releases)
        except KnowledgeError:raise MaintenanceError("maintenance.inventory_unavailable") from None
        specs=[];own=[];basis=None
        if not reason:
            visible,own=views;basis=_digest([{"ref":e["ref"],"dependencies":e["dependencies"]} for e in entries])
            groups={};selectors={};fields={}
            for e in own:
                r=e["ref"];sig=_behavior(e);groups.setdefault(sig,[]).append(r);selector=_selector(e)
                if selector:selectors.setdefault(selector,{}).setdefault(sig,[]).append(r)
                for key,f in _field_contracts(e):fields.setdefault(key,{}).setdefault(f,[]).append(r)
            for key,refs in groups.items():
                for other in refs[1:]:specs.append(("duplicate_structure_candidate",[refs[0],other],{"behavior_digest":key}))
            for kind,sections in (("selector_collision_candidate",selectors),("field_contract_conflict_candidate",fields)):
                for key,parts in sections.items():
                    if len(parts)>1:
                        first=next(iter(parts.values()))[0]
                        for part in list(parts.values())[1:]:specs.append((kind,[first,part[0]],{"selector_digest":key}))
            by_digest={e["ref"]["digest"]:e for e in entries};used=set();pending=[d for e in visible for d in e["dependencies"]]
            while pending:
                d=pending.pop()
                if d["digest"] in used:continue
                used.add(d["digest"])
                if d["digest"] in by_digest:pending.extend(by_digest[d["digest"]]["dependencies"])
            currents={_family(e["ref"]):e["ref"] for e in visible}
            for e in own:
                r=e["ref"]
                if r["digest"] not in used:specs.append(("no_visible_registry_consumers",[r],{"visible_reverse_reachability":0,"runtime_usage":"unknown","visibility":"authorized_only"}))
                for dep in e["dependencies"]:
                    current=currents.get(_family(dep))
                    if current and dep!=current:specs.append(("stale_dependency_pin",[r,dep,current],{"pinned":dep,"visible_head":current}))
            if len(specs)>_MAX_FINDINGS:specs=[];reason="maintenance.finding_limit"
        with self._store._tx(write=True) as db:
            prior,fp=self._op(db,operation_id,req)
            if prior is not None:self._authorize_scan(db,prior);return prior
            self._auth("scan.run",None,_RESEARCH);pending=[]
            if not reason:
                for kind,targets,evidence in specs:
                    targets=_unique_refs(targets);self._references(targets)
                    body=self._body("finding",finding=kind,through=through,inventory_digest=basis,
                                    refs=targets,evidence=evidence,advisory_only=True)
                    r=self._ref("finding",_digest(body));self._auth("finding.write",r,_RESEARCH);pending.append((r,body))
            report=self._body("scan",through=through,inventory_digest=basis,visibility="authorized_only",reviewed_at=self._now().isoformat(),
                         status="incomplete" if reason else "reviewed",reason=reason,
                         own_heads=sorted([e["ref"] for e in own],key=_json) if not reason else [],
                         findings=sorted([r for r,_ in pending],key=_json),advisory_only=True)
            if len(canonical_json(report))>_MAX_DOC:
                pending=[];report.update(status="incomplete",reason="maintenance.report_limit",own_heads=[],findings=[])
            for ref,body in pending:_need(self._put(db,"finding",body)==ref,"maintenance.corrupt")
            result=self._put(db,"scan",report);self._auth("scan.read",result,_RESEARCH);return self._record(db,operation_id,fp,result)
    def _authorize_scan(self,db,ref):
        self._auth("scan.read",ref,_READ);body=self._get(db,ref);self._references(body["own_heads"])
        for f in body["findings"]:
            self._auth("finding.read",f,_READ);self._references(self._get(db,f)["refs"])
        return body
    def read_scan(self,ref):
        ref=self._check(ref,"scan")
        with self._store._tx() as db:return self._authorize_scan(db,ref)
    def _finding(self,db,ref):
        self._auth("finding.read",ref,_READ);doc=self._get(db,ref);self._references(doc["refs"]);return doc
    def read_finding(self,ref):
        ref=self._check(ref,"finding")
        with self._store._tx() as db:return {"ref":ref,"finding":self._finding(db,ref),"review":self._latest(db,ref)}
    def review_finding(self,ref,*,decision,expected_revision,operation_id):
        ref=self._check(ref,"finding");_need(decision in ("investigate","dismiss","retain_both") and _integer(expected_revision,0,_MAX_INT-1))
        self._auth("finding.review",ref,_OWNER);req={"action":"finding.review","ref":ref,"decision":decision,"expected_revision":expected_revision}
        with self._store._tx(write=True) as db:
            self._finding(db,ref);prior,fp=self._op(db,operation_id,req)
            if prior is not None:return prior
            self._auth("finding.review",ref,_OWNER)
            return self._record(db,operation_id,fp,self._decide(db,ref,decision,expected_revision))
    def recommend_research(self,ref,*,review_digest,operation_id):
        ref=self._check(ref,"finding");_need(_match(_DIGEST,review_digest));self._auth("finding.apply",ref,_OWNER)
        req={"action":"finding.apply","ref":ref,"review_digest":review_digest}
        with self._store._tx(write=True) as db:
            f=self._finding(db,ref);prior,fp=self._op(db,operation_id,req)
            if prior is not None:return prior
            last=self._latest(db,ref);_need(last is not None and last["digest"]==review_digest and last["decision"]=="investigate","maintenance.review_required")
            _need(self._knowledge.snapshot()==f["through"],"maintenance.stale_inventory");self._auth("finding.apply",ref,_OWNER)
            body=self._body("recommendation",finding_ref=ref,review_digest=review_digest,trigger_kind="dream",finding=f["finding"],
                 baseline_refs=f["refs"],through=f["through"],required_gate="ordinary_domain_validation_and_release_cas",
                 state="owner_reviewed_research_recommended",publication_authority=False,task_dispatched=False,delete_authority=False)
            return self._record(db,operation_id,fp,self._put(db,"recommendation",body))
    def read_recommendation(self,ref):
        ref=self._check(ref,"recommendation");self._auth("recommendation.read",ref,_READ)
        with self._store._tx() as db:
            d=self._get(db,ref);self._finding(db,d["finding_ref"]);last=self._latest(db,d["finding_ref"])
            return {"ref":ref,"recommendation":d,"review_and_inventory_current":last is not None and last["digest"]==d["review_digest"] and self._knowledge.snapshot()==d["through"]}
    def propose_summary(self,*,title,lesson,limitations,tags,outcome,research_refs,release_refs,audience,operation_id):
        self._auth("summary.propose",None,_RESEARCH)
        _need(type(limitations) is list and len(limitations)<=6 and type(tags) is list and len(tags)<=16 and all(_match(_TAG,t) for t in tags) and len(set(tags))==len(tags)
              and outcome in ("verified","blocked","incomplete") and type(research_refs) is list and 1<=len(research_refs)<=_MAX_REFS
              and type(release_refs) is list and len(release_refs)<=_MAX_REFS and type(audience) is list and 1<=len(audience)<=_MAX_AUDIENCE
              and all(_match(_ID,a) for a in audience) and len(set(audience))==len(audience))
        research=[];releases=[]
        for r in research_refs:
            _need(type(r) is dict and set(r)=={"scope","domain","kind","id","digest"} and r["scope"]==self._knowledge.scope and r["domain"]==self._domain and r["kind"] in ("research","evaluation") and _match(_ID,r["id"]) and _match(_DIGEST,r["digest"]),"maintenance.reference_unavailable")
            research.append(_copy(r))
        _need(any(r["kind"]=="research" for r in research))
        for r in release_refs:
            _need(type(r) is dict and set(r)=={"scope","domain","kind","id","version","digest"} and r["scope"]==self._knowledge.scope
                 and type(r["domain"]) is str and r["domain"] in _DOMAINS and type(r["kind"]) is str and r["kind"] in _RELEASE_KINDS
                 and _match(_ID,r["id"]) and _match(_VERSION,r["version"]) and _match(_DIGEST,r["digest"]),"maintenance.reference_unavailable")
            releases.append(_copy(r))
        _need(outcome!="verified" or any(r["domain"]==self._domain for r in releases),"maintenance.reference_unavailable")
        research=_unique_refs(research);releases=_unique_refs(releases);_need(len(research)==len(research_refs) and len(releases)==len(release_refs))
        body=self._body("summary",title=_text(title,120),lesson=_text(lesson,1000),limitations=[_text(t,180) for t in limitations],
                      tags=sorted(tags),outcome=outcome,research_refs=research,release_refs=releases,audience=sorted(audience),informational_only=True)
        ref=self._ref("summary",_digest(body));req={"action":"summary.propose","ref":ref}
        self._auth("summary.propose",ref,_RESEARCH)
        with self._store._tx(write=True) as db:
            self._auth("summary.propose",ref,_RESEARCH);self._references(releases,evidence=research)
            prior,fp=self._op(db,operation_id,req)
            if prior is not None:return prior
            result=self._put(db,"summary",body)
            for a in body["audience"]:db.execute("INSERT INTO k15_audience VALUES(?,?,'summary',?,?) ON CONFLICT DO NOTHING",(self._scope,self._domain,ref["digest"],a))
            return self._record(db,operation_id,fp,result)
    def summary_review_material(self,ref):
        ref=self._check(ref,"summary");self._auth("summary.review",ref,_OWNER)
        with self._store._tx() as db:
            d=self._get(db,ref);self._references(d["release_refs"],evidence=d["research_refs"])
            return {"ref":ref,"summary":d,"review":self._latest(db,ref)}
    def review_summary(self,ref,*,decision,safe_for_reuse,expected_revision,operation_id):
        ref=self._check(ref,"summary");_need(decision in ("approve","revoke") and type(safe_for_reuse) is bool and (decision=="approve")==safe_for_reuse,"maintenance.summary_review_explicit")
        _need(_integer(expected_revision,0,_MAX_INT-1));self._auth("summary.review",ref,_OWNER)
        req={"action":"summary.review","ref":ref,"decision":decision,"safe_for_reuse":safe_for_reuse,"expected_revision":expected_revision}
        with self._store._tx(write=True) as db:
            d=self._get(db,ref)
            if decision=="approve":self._references(d["release_refs"],evidence=d["research_refs"])
            prior,fp=self._op(db,operation_id,req)
            if prior is not None:return prior
            self._auth("summary.review",ref,_OWNER);return self._record(db,operation_id,fp,self._decide(db,ref,decision,expected_revision))
    def _approved(self,db,ref):
        self._auth("summary.read",ref,_READ);review=self._latest(db,ref);_need(review is not None and review["decision"]=="approve","maintenance.not_found")
        member=db.execute("SELECT 1 FROM k15_audience WHERE scope=? AND domain=? AND digest=? AND principal=?",(self._scope,self._domain,ref["digest"],self._actor)).fetchone()
        _need("owner" in self._roles or member is not None,"maintenance.not_found")
        d=self._get(db,ref);_need("owner" in self._roles or self._actor in d["audience"],"maintenance.not_found")
        self._references(d["release_refs"],evidence=d["research_refs"]);self._auth("summary.read",ref,_READ);return d,review
    def read_summary(self,ref):
        ref=self._check(ref,"summary")
        with self._store._tx() as db:
            d,review=self._approved(db,ref);visible={k:d[k] for k in ("title","lesson","limitations","tags","outcome","research_refs","release_refs","informational_only")}
            return {"ref":ref,"summary":visible,"approval_digest":review["digest"],"release_currentness":self._currentness(d["release_refs"]) if d["release_refs"] else "not_bound"}
    def search_summaries(self,query,*,limit=10,include_historical=False):
        self._auth("summary.search",None,_READ);_need(_integer(limit,1,32) and type(include_historical) is bool);q=_words(_text(query,160));_need(bool(q));hits=[]
        with self._store._tx() as db:
            sql="""SELECT d.digest FROM k15_documents d JOIN k15_decisions r ON r.scope=d.scope AND r.domain=d.domain AND r.kind=d.kind AND r.target=d.digest
                WHERE d.scope=? AND d.domain=? AND d.kind='summary' AND r.decision='approve' AND r.revision=(SELECT MAX(p.revision) FROM k15_decisions p WHERE p.scope=d.scope AND p.domain=d.domain AND p.kind=d.kind AND p.target=d.digest)"""
            params=[self._scope,self._domain]
            if "owner" not in self._roles:
                sql+=" AND EXISTS(SELECT 1 FROM k15_audience a WHERE a.scope=d.scope AND a.domain=d.domain AND a.digest=d.digest AND a.principal=?)";params.append(self._actor)
            rows=db.execute(sql+" ORDER BY d.digest LIMIT ?",(*params,_MAX_ROWS+1)).fetchall();_need(len(rows)<=_MAX_ROWS,"maintenance.search_limit")
            for digest, in rows:
                ref=self._ref("summary",digest)
                try:d,review=self._approved(db,ref)
                except MaintenanceError as ex:
                    if str(ex) in ("maintenance.denied","maintenance.not_found","maintenance.reference_unavailable"):continue
                    raise
                current=self._currentness(d["release_refs"]) if d["release_refs"] else "not_bound"
                if current in ("historical","unknown") and not include_historical:continue
                score=3*len(q&_words(d["title"]+" "+" ".join(d["tags"])))+len(q&_words(d["lesson"]+" "+" ".join(d["limitations"])))
                if score:hits.append({"ref":ref,"title":d["title"],"tags":d["tags"],"outcome":d["outcome"],"score":score,"release_currentness":current,"approval_digest":review["digest"]})
        hits.sort(key=lambda x:(-x["score"],x["ref"]["digest"]))
        return {"hits":hits[:limit],"matched":len(hits),"method":"local_approved_lexical","historical_included":include_historical,"applicability_proven":False}
