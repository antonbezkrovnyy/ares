"""Profile-bound per-task public and owner-encrypted trace shards for K20.

Uses the existing durable ResearchTrace F02/F04/K05 receipt readback, not
provider response logs and not a renamed K07/StudyTrace/1 artifact. One shard
per exact role/task; a small index retains the complete 18-role denominator.
Trace is diagnostic: an acceptance digest records a separately verified owner
action, never authorizes publication/activation or infers success from phases.
"""
from __future__ import annotations
import base64,os,stat
from copy import deepcopy
from decimal import Decimal,localcontext
from pathlib import Path
from uuid import UUID
from .contracts import canonical_json,content_digest,load_json,validate_contract
from .coordinated_chain_admission import (PROFILE,ROLE_BY_NAME,ROLE_ORDER,ROLE_SPECS,MAX_CHAIN_CALLS,
    ChainManualAdmission,verify_domain_role,digest,need)
from .experiment_admission import OWNER_EVIDENCE
from .research_trace import (ResearchTrace,_task,_turn,_id,_number,_choice,_flag,_TOOLS,_FEEDBACK_TOOLS,
    _atomic,_read_file,validate_recipient,MAX_DETAIL,MAX_PUBLIC,MAX_PRIVATE,MAX_ENVELOPE,TraceCapacityError)
from .domains import demo_scope
from .research_gateway import _script_rule

VERSION="ares.synthetic.coordinated-chain.trace-shard/1"
INDEX_VERSION="ares.synthetic.coordinated-chain.trace-index/1"
OWNER_VERSION="ares.synthetic.coordinated-chain.owner-shard/1"
PUBLIC_FILE="trace-public.json"
OWNER_FILE="trace-owner.enc.json"
INDEX_FILE="trace-index.json"
# The index has only 18 role summaries, no turns, no hypotheses or feedback.
MAX_INDEX=128*1024
_SCOPE=content_digest(demo_scope())
_BASE_TOOLS=("inspect","search","read","draft","repair","preview","test","stage")
_BIND=("profile","run_id","case_id","manifest_digest","runtime_sha256","transport","recipient_sha256")
_SLOT_BIND=("role","ordinal","task_id","domain","task_kind","scope_digest","route_digest","task_binding_digest")
_STATES={"intent","reserved","dispatching","dispatched","settled","released","unknown"}
_GRAPH_FLAGS={"found","disclosed","drafted","matches_teaching","passed","positive","negative","boundary","teaching_fit","training_fit","reuse_available","staged","complete"}
_GRAPH_COUNTS={"slot":7,"observations":256,"children":32,"checks":256}


def ident(v):
    try:return type(v) is str and UUID(v).version==4 and str(UUID(v))==v
    except (ValueError,TypeError,AttributeError):return False

def _bound(b):
    need(type(b) is dict and b.get("profile")==PROFILE and ident(b.get("run_id")) and ident(b.get("case_id")) and
         all(digest(b.get(k)) for k in ("manifest_digest","runtime_sha256","recipient_sha256")) and
         b.get("transport") in {"http-loopback-test","authorized-http-research"},"trace_binding")
    return {k:b[k] for k in _BIND}

def _slot(b):
    role=ROLE_BY_NAME.get(b.get("role"))
    need(role is not None and b.get("ordinal")==ROLE_ORDER.index(role.role)+1 and type(b.get("ordinal")) is int and
         b.get("domain")==role.domain and b.get("task_kind")==role.task_kind and ident(b.get("task_id")) and
         b.get("scope_digest")==_SCOPE and all(digest(b.get(k)) for k in ("route_digest","task_binding_digest")),"trace_binding")
    return {k:b[k] for k in _SLOT_BIND}

def _allowed_tools(role):
    if role.role=="parser":return {"parser.graph."+n for n in _BASE_TOOLS}
    if role.role in {"module","class"}:return {"taxonomy."+role.role+"."+n for n in _BASE_TOOLS}|{
        "taxonomy."+n for n in ("report_feedback","list_open_feedback","get_feedback")}
    if role.role=="normalization":return {"normalization.profile_"+n for n in ("get","check","materialize")}
    if role.role=="taxonomy":return {"taxonomy."+n for n in _TOOLS["taxonomy"]|_FEEDBACK_TOOLS}
    tools={"normalization.asset."+n for n in _BASE_TOOLS}|{
        "normalization."+n for n in ("report_feedback","list_open_feedback","get_feedback")}
    if role.role=="chain-profile":tools|={"normalization.asset.chain_"+n for n in ("find","read","preview")}
    return tools

def _graph_summary(raw):
    out={k:raw[k] for k in _GRAPH_FLAGS if type(raw.get(k)) is bool}
    out.update({k:raw[k] for k,v in _GRAPH_COUNTS.items() if _number(raw.get(k),v) is not None})
    if raw.get("status") in {"unique_match","unknown_format","candidate_rejected","ambiguous_parser","parser_error"}:out["status"]=raw["status"]
    slots=raw.get("slots")
    if type(slots) is list and len(slots)<=32 and all(_number(x,31) is not None for x in slots):out["slots"]=slots[:]
    return out

def _project_task(role,row):
    # Existing projection retains only safe typed enums/counts/digests. Extra
    # graph/module/class tool identities are a closed *role* whitelist here;
    # old archive phase rules and their tool allowlist remain unchanged.
    projected=_task(role.domain,row,OWNER_EVIDENCE,scalable=True)
    valid=_allowed_tools(role)
    for raw,c in zip(row.get("turns",[]),projected["turns"]):
        action=raw.get("decision",{})
        tool=action.get("tool_id") if type(action) is dict else None
        if tool is not None:
            need(type(tool) is str and tool in valid,"trace_tool")
            c["decision"]["tool_id"]=tool
            if role.role=="parser":
                args=action.get("args",{});need(type(args) is dict,"trace_tool")
                if tool.endswith(".search") and args.get("mode") in {"approved","keyword","children"}:
                    c["decision"].setdefault("args",{})["mode"]=args["mode"]
                if tool.endswith(".read") and args.get("target") in {"catalog","child"}:
                    c["decision"].setdefault("args",{})["target"]=args["target"]
                if tool.endswith(".read") and _number(args.get("slot"),31) is not None:
                    c["decision"].setdefault("args",{})["slot"]=args["slot"]
                if type(raw.get("summary")) is dict:c["summary"]=_graph_summary(raw["summary"])
        if c.get("receipt") in {"success","rejected"}:
            need(c["decision"].get("tool_id") in valid and all(k in c for k in ("operation_id","invocation_id","tool_digest","args_digest","step_id","call_id")),"trace_receipt")
        need(c.get("state") in _STATES and ident(c.get("call_id")),"trace_call")
    # Reference archive regression phases do not apply to these tasks; keep
    # the direct verified receipt/decision observations and no acceptance flag.
    projected.pop("analysis",None)
    if _number(row.get("pending_effects")) is not None:projected["pending_effects"]=row["pending_effects"]
    return projected

def public_shard(payload):
    need(type(payload)is dict and payload.get("version")==VERSION,"trace_schema")
    b=_bound(payload);slot=_slot(payload);role=ROLE_BY_NAME[slot["role"]]
    task=_project_task(role,payload["task"])
    need(task.get("task_id")==slot["task_id"] and task.get("domain")==role.domain and task.get("state") is not None,"trace_binding")
    calls=[r["call_id"]for r in task["turns"]]
    need(len(calls)==len(set(calls)),"trace_overlap")
    return {"version":VERSION,**b,**slot,"task":task}

def validate_public_shard(payload):
    try:
        value=public_shard(payload);wire=canonical_json(payload)
        if len(wire)>MAX_PUBLIC:raise TraceCapacityError()
        need(wire==canonical_json(value),"trace_not_public")
        return value
    except (KeyError,TypeError,AttributeError) as exc:raise ValueError("coordinated.chain.trace_schema") from None

def _header(public):
    return {"version":OWNER_VERSION,**{k:public[k] for k in (*_BIND,*_SLOT_BIND)},
            "algorithm":"RSA-3072-OAEP-SHA256+AES-256-GCM","public_sha256":content_digest(public)}

def _seal(public,private,key):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    body=canonical_json(private)
    if len(body)>MAX_PRIVATE:raise TraceCapacityError()
    header=_header(public);session=AESGCM.generate_key(bit_length=256);nonce=os.urandom(12)
    wrapped=key.encrypt(session,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    cipher=AESGCM(session).encrypt(nonce,body,canonical_json(header));encode=lambda v:base64.b64encode(v).decode('ascii')
    return {"header":header,"wrapped_key":encode(wrapped),"nonce":encode(nonce),"ciphertext":encode(cipher)}

def _decoded(envelope,public):
    need(type(envelope)is dict and set(envelope)=={"header","wrapped_key","nonce","ciphertext"} and
         envelope["header"]==_header(public),"trace_envelope")
    try:parts=[base64.b64decode(envelope[k],validate=True) for k in ("wrapped_key","nonce","ciphertext")]
    except Exception:raise ValueError("coordinated.chain.trace_envelope") from None
    need(len(parts[0])==384 and len(parts[1])==12 and 16<=len(parts[2])<=MAX_PRIVATE+16,"trace_envelope")
    return parts

def decrypt_owner_shard(envelope,public,private_key):
    """Owner-only offline decryption, never part of the provider workflow."""
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    public=validate_public_shard(public)
    pem=private_key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    validate_recipient(pem,public["recipient_sha256"])
    wrapped,nonce,cipher=_decoded(envelope,public)
    session=private_key.decrypt(wrapped,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    obj=load_json(AESGCM(session).decrypt(nonce,cipher,canonical_json(envelope["header"])))
    need(type(obj)is dict and set(obj)=={"version","public","owner_diagnostics","explicit_feedback"} and
         obj["version"]==OWNER_VERSION and obj["public"]==public and type(obj["owner_diagnostics"])is list and
         type(obj["explicit_feedback"])is list,"trace_envelope")
    return obj

def _sync(path,body,maximum):
    _atomic(path,body,maximum)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def _directory(path):
    s=path.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o077,"trace_directory")

def _immutable(previous,current):
    a={x["call_id"]:x for x in previous["task"]["turns"]};b={x["call_id"]:x for x in current["task"]["turns"]}
    need(set(a)<=set(b),"trace_lost_call")
    for cid,x in a.items():
        y=b[cid]
        if x["state"] in {"settled","released"}:
            need(y["state"]==x["state"] and all(y.get(k)==x.get(k) for k in ("actual_input_tokens","actual_output_tokens","actual_cost","decision_digest")),"trace_changed_call")
        if x.get("receipt") in {"success","rejected"}:
            need(all(y.get(k)==v for k,v in x.items()if k not in {"sequence","provider_ms"}),"trace_changed_effect")

def _usage(shards,currency,final):
    turns=[r for s in shards for r in s["task"]["turns"]]
    # Do not double count a F03-only intent as a reservation/physical POST.
    ledger=[r for r in turns if r["state"]!="intent"]
    settled=[r for r in ledger if r["state"]=="settled"]
    pending=[r for r in ledger if r["state"]not in {"settled","released"}]
    complete=final and len(turns)==len(ledger) and not pending and all(s["task"].get("trace_status") is None for s in shards)
    keys=("reserved_input_tokens","reserved_output_tokens")
    actual_keys=("actual_input_tokens","actual_output_tokens")
    if any(k not in r for r in ledger for k in keys) or any(k not in r for r in settled for k in actual_keys):complete=False
    need(all(r[k]["currency"]==currency for r in ledger for k in ("actual_cost","estimated_max_cost")if k in r),"trace_currency")
    if any("actual_cost"not in r for r in settled) or any("estimated_max_cost"not in r for r in pending):complete=False
    with localcontext()as ctx:
        ctx.prec=100
        actual=sum((Decimal(r["actual_cost"]["amount"])for r in settled if "actual_cost"in r),Decimal(0))
        reserve=sum((Decimal(r["estimated_max_cost"]["amount"])for r in pending if "estimated_max_cost"in r),Decimal(0))
    result={"ledger_rows":len(ledger),"settled_rows":len(settled),"released_rows":sum(r["state"]=="released"for r in ledger),
            "unsettled_rows":len(pending),"intent_only_rows":len(turns)-len(ledger),"accounting_complete":complete,
            "known_reserved_input_tokens":sum(r.get("reserved_input_tokens",0)for r in ledger),
            "known_reserved_output_tokens":sum(r.get("reserved_output_tokens",0)for r in ledger),
            "known_settled_input_tokens":sum(r.get("actual_input_tokens",0)for r in settled),
            "known_settled_output_tokens":sum(r.get("actual_output_tokens",0)for r in settled),
            "currency":currency,"known_settled_cost":format(actual,'f'),"outstanding_reserved_cost":format(reserve,'f'),
            "confirmed_cost":format(actual,'f')if complete else None}
    result["actual_input_tokens"]=result["known_settled_input_tokens"]if complete else None
    result["actual_output_tokens"]=result["known_settled_output_tokens"]if complete else None
    return result

def _check_index(index,shards):
    """Exact public projection by artifact identities, never arbitrary reports."""
    need(type(index)is dict and index.get("version")==INDEX_VERSION,"trace_index")
    b=_bound(index);need(index.get("status")in {"running","stopped","complete"} and type(index.get("rows_reconciled"))is bool,"trace_index")
    currency=validate_contract("Money",{"currency":index.get("currency"),"amount":"0"})["currency"]
    need(type(index.get("roles"))is list and len(index["roles"])==len(ROLE_ORDER),"trace_index")
    parsed=[];calls=set();tasks=set();seen_unaccepted=False;projections=[]
    for ordinal,(name,row) in enumerate(zip(ROLE_ORDER,index["roles"]),1):
        need(type(row)is dict and row.get("role")==name and row.get("ordinal")==ordinal,"trace_index")
        s=shards.get(name)
        if s is None:
            need(row=={"role":name,"ordinal":ordinal,"status":"not_run"},"trace_index")
            seen_unaccepted=True;parsed.append(row);continue
        need(not seen_unaccepted,"trace_order")
        s=validate_public_shard(s);need(all(s[k]==v for k,v in b.items())and s["role"]==name,"trace_binding")
        tid=s["task_id"];new={r["call_id"]for r in s["task"]["turns"]}
        need(tid not in tasks and not calls.intersection(new),"trace_overlap");tasks.add(tid);calls.update(new)
        expected={"role":name,"ordinal":ordinal,"status":"captured","task_id":tid,"shard_digest":content_digest(s)}
        if row.get("status")=="owner_accepted":
            need(digest(row.get("owner_acceptance_digest")) and s["task"]["state"]=="SUCCEEDED" and
                 s["task"].get("pending_effects")==0 and s["task"].get("trace_status")is None and
                 s["task"]["turns"] and all(r["state"]in {"settled","released"} for r in s["task"]["turns"]) and
                 any(r["state"]=="settled" for r in s["task"]["turns"]),"trace_owner_acceptance")
            expected.update(status="owner_accepted",owner_acceptance_digest=row["owner_acceptance_digest"])
        else:seen_unaccepted=True
        need(row==expected,"trace_index");parsed.append(expected);projections.append(s)
    need(set(shards)=={x["role"]for x in parsed if x["status"]!="not_run"}and sum(len(s["task"]["turns"])for s in projections)<=MAX_CHAIN_CALLS,"trace_index")
    need(index["status"]!="running" or index["rows_reconciled"]is False,"trace_index")
    status=index["status"];proof=index.get("final_owner_proof_digest")
    usage=_usage(projections,currency,index["rows_reconciled"])
    if status=="complete":
        need(digest(proof) and all(r["status"]=="owner_accepted"for r in parsed) and usage["accounting_complete"],"trace_incomplete")
    else:need(proof is None,"trace_incomplete")
    return {"version":INDEX_VERSION,**b,"status":status,"currency":currency,"rows_reconciled":index["rows_reconciled"],
            "roles":parsed,"usage":usage,"final_owner_proof_digest":proof}

def validate_public_index(index,shards):
    try:
        expected=_check_index(index,shards);wire=canonical_json(index)
        need(len(wire)<=MAX_INDEX and canonical_json(expected)==wire,"trace_not_public")
        return expected
    except (KeyError,TypeError,AttributeError):raise ValueError("coordinated.chain.trace_index")from None


class _RoleCapture(ResearchTrace):
    """One instance per task; base capture still verifies actual F02/F04/K05.

    This avoids changing archive's one-task-per-domain identity model. Its
    overridden snapshot uses only our distinct role-bound schema/envelope.
    """
    def __init__(self,outer,directory,role,slot):
        self.outer,self.role,self.slot=outer,role,slot;self._source=None
        super().__init__(directory,synthetic_authorized=True,public_key=outer.admission.route.owner_public_key,
                         fingerprint=outer.admission.route.owner_fingerprint)

    def capture(self,owner,material,domain,task_ref,route,workflow,gateway):
        self._source=(owner,material,task_ref,route,gateway)
        try:return super().capture(owner,material,domain,task_ref,route,workflow,gateway)
        finally:self._source=None

    def _capture_task_projection(self,name,row):
        owner,material,task_ref,route,gateway=self._source
        row["pending_effects"]=len(owner.list_pending_effects(task_ref["id"]))
        # The base author's legacy hypothesis conversion lacks graph/asset
        # authoring context. Re-read *only* the verified settled action and exact
        # immutable K05 context to derive its bounded structured wire form;
        # never save prompt, training, hidden controls or provider body.
        for r in row.get("turns",[]):
            cid=r.get("call_id")
            if r.get("state")!="settled" or r.get("decision",{}).get("action")!="propose":continue
            try:
                entry=gateway.get(cid);binding,action=material._settled(entry,task_ref,route)
                stored=material._row(cid);env=load_json(stored["context"]);ref=load_json(stored["context_ref"])
                need(binding==load_json(stored["binding"])and binding["call"]==cid and
                     content_digest(env)==ref["version"]["content_digest"]and len(canonical_json(env))==ref["size_bytes"] and
                     action==r["decision"],"trace_binding")
                hyp=_script_rule(action["rule"],env)
                detail=self._details.setdefault(cid,{})
                if len(canonical_json(hyp))<=8192:detail.pop("hypothesis_omitted",None);detail["hypothesis"]=hyp
                else:detail.pop("hypothesis",None);detail["hypothesis_omitted"]="size_limit"
            except Exception:
                detail=self._details.setdefault(cid,{})
                detail.pop("hypothesis",None);detail["hypothesis_omitted"]="unavailable"
        return _project_task(self.role,row)

    def snapshot(self,journal):
        self._journal=journal
        if not self._tasks:return None
        task=self._tasks[self.role.domain]
        public=public_shard({"version":VERSION,**self.outer.binding,**self.slot,"task":task})
        details=[];budget=0
        for row in task["turns"]:
            cid=row["call_id"]
            if cid not in self._details:continue
            item={"call_id":cid,"detail":self._details[cid]};n=len(canonical_json(item))
            if budget+n>MAX_DETAIL:item={"call_id":cid,"detail_omitted":"size_limit"}
            else:budget+=n
            details.append(item)
        private={"version":OWNER_VERSION,"public":public,"owner_diagnostics":details,
                 "explicit_feedback":[self._feedback[c]for r in task["turns"]if(c:=r["call_id"])in self._feedback]}
        return self.outer._write(self.role.role,public,private,self._key)


class ChainTrace:
    def __init__(self,directory,admission,*,run_id,case_id):
        need(type(admission)is ChainManualAdmission,"trace_admission");p=Path(directory)
        _directory(p);need(not (p/INDEX_FILE).exists(),"trace_existing")
        identity=admission.public_identity()
        self.root=p;self.admission=admission;self.binding=_bound({**identity,"run_id":run_id,"case_id":case_id})
        self._captures={};self._shards={};self._accepted={};self._status="running";self._proof=None;self._reconciled=False
        self._state=None;self._capture_failed=False
        self._index()

    def _index(self):
        rows=[]
        for ordinal,name in enumerate(ROLE_ORDER,1):
            row={"role":name,"ordinal":ordinal,"status":"not_run"};s=self._shards.get(name)
            if s is not None:row.update(status="captured",task_id=s["task_id"],shard_digest=content_digest(s))
            if name in self._accepted:row.update(status="owner_accepted",owner_acceptance_digest=self._accepted[name])
            rows.append(row)
        index=_check_index({"version":INDEX_VERSION,**self.binding,"status":self._status,
            "currency":self.admission.route.config.currency,"roles":rows,"rows_reconciled":self._reconciled,
            "final_owner_proof_digest":self._proof},self._shards)
        _sync(self.root/INDEX_FILE,index,MAX_INDEX);return deepcopy(index)

    def _write(self,name,public,private,key):
        need(self._status=="running"and not self._capture_failed and name not in self._accepted and self.admission.manifest(),"trace_state")
        previous=self._shards.get(name)
        if previous is not None:_immutable(previous,public)
        current={**self._shards,name:public}
        ids=[r["call_id"]for s in current.values()for r in s["task"]["turns"]]
        need(len(ids)==len(set(ids)) and len(ids)<=MAX_CHAIN_CALLS and
             sum(r["state"]!="intent"for s in current.values()for r in s["task"]["turns"])<=self.admission.route.admission.calls and
             sum(r["state"]!="intent"for r in public["task"]["turns"])<=self.admission.route.admission.role(name).model_calls,"trace_budget")
        # Verify canonical public representation *before* sealing bytes.
        validate_public_shard(public);d=self._captures[name].directory
        enc=_seal(public,private,key);_sync(d/OWNER_FILE,enc,MAX_ENVELOPE);_sync(d/PUBLIC_FILE,public,MAX_PUBLIC)
        self._shards[name]=public;self._index();return deepcopy(public)

    def capture(self,name,owner,material,domain,task_ref,route,workflow,gateway):
        need(self._status=="running"and not self._capture_failed and name not in self._accepted,"trace_state")
        need(workflow.session is owner and workflow.gateway is gateway and owner.scope==demo_scope(),"trace_binding")
        if self._state is None:self._state=(owner,workflow,gateway)
        else:need(all(a is b for a,b in zip(self._state,(owner,workflow,gateway))),"trace_binding")
        task=owner.get_task(task_ref["id"]);role=verify_domain_role(name,domain,task)
        need(task_ref["scope"]==owner.scope==material.scope==domain.scope and task["task_id"]==task_ref["id"],"trace_binding")
        material.grant(task_ref,route,role.domain)
        slot=_slot({"role":name,"ordinal":ROLE_ORDER.index(name)+1,"task_id":task["task_id"],"domain":role.domain,
            "task_kind":role.task_kind,"scope_digest":content_digest(owner.scope),"route_digest":content_digest(route),
            "task_binding_digest":content_digest({"task_ref":task_ref,"kind":task["kind"],"inputs":task["input_refs"],
                "goal":task["goal_criteria"],"descriptor":domain.descriptor.definition_ref,"route":route})})
        q=self._captures.get(name)
        if q is None:
            need(name==ROLE_ORDER[len(self._captures)] and set(self._captures)==set(self._accepted) and
                 task["task_id"] not in {c.slot["task_id"]for c in self._captures.values()},"trace_order")
            d=self.root/f'{slot["ordinal"]:02d}';d.mkdir(mode=0o700,exist_ok=False)
            q=_RoleCapture(self,d,role,slot);self._captures[name]=q
        else:need(q.slot==slot,"trace_binding")
        # If capture fails, no further intent/handoff is authorized by host;
        # index remains partial and final totals null until independent ledger
        # reconciliation. Never swallow a trace failure and continue spending.
        try:q.capture(owner,material,domain,task_ref,route,workflow,gateway)
        except BaseException:
            self._capture_failed=True
            raise
        return deepcopy(self._shards[name])

    def record_latency(self,call_id,milliseconds):
        need(self._status=="running"and not self._capture_failed and len(self._captures)>len(self._accepted)and
             ident(call_id)and _number(milliseconds,86_400_000)is not None,"trace_latency")
        active=ROLE_ORDER[len(self._accepted)];latencies=self._captures[active]._latencies
        need(call_id not in latencies or latencies[call_id]==milliseconds,"trace_latency")
        need(len(latencies)<=self.admission.route.admission.role(active).model_calls,"trace_budget")
        latencies[call_id]=milliseconds

    def record_owner_acceptance(self,name,exact_gate_digest):
        """Call ONLY after actual separate owner terminal+publication readback."""
        need(self._status=="running"and not self._capture_failed and len(self._accepted)<len(ROLE_ORDER)and
             name==ROLE_ORDER[len(self._accepted)] and name in self._shards and digest(exact_gate_digest),"trace_owner_acceptance")
        # Reproject and validate the hypothetical index before committing.
        self._accepted[name]=exact_gate_digest
        try:return self._index()
        except BaseException:self._accepted.pop(name,None);raise

    def _reconcile_ledger(self):
        if self._state is None:return False
        owner,workflow,gateway=self._state
        known={r["call_id"]:(s["task_id"],r)for s in self._shards.values()for r in s["task"]["turns"]if r["state"]!="intent"}
        try:
            with owner.atomic()as db:
                rows=db.execute("SELECT call_id,task_id,state FROM f04_call WHERE scope=?",(owner.scope_key,)).fetchall()
            if set(known)!={r[0]for r in rows}:return False
            for cid,tid,state in rows:
                expect,projected=known[cid];actual=gateway.get(cid)
                if expect!=tid or state!=projected["state"] or actual is None or actual["state"]!=state:return False
                if any(actual.get(k)!=projected.get(k)for k in ("reserved_input_tokens","reserved_output_tokens",
                        "actual_input_tokens","actual_output_tokens","estimated_max_cost","actual_cost")):return False
            return True
        except Exception:return False

    def finalize(self,status,*,final_owner_proof_digest=None):
        """Read back the whole authoritative F04 scope, not caller-supplied totals.

        Missing/unknown rows and interrupted capture remain null actual totals.
        The separate host verifies owner gates, Rust admission/replay/repeat and
        supplies only their exact proof digest; this class grants no authority.
        """
        need(self._status=="running"and status in {"stopped","complete"},"trace_state")
        reconciled=self._reconcile_ledger()
        need(status!="complete" or (reconciled and not self._capture_failed),"trace_reconcile")
        self._status,self._reconciled,self._proof=status,reconciled,final_owner_proof_digest
        try:return self._index()
        except BaseException:self._status,self._reconciled,self._proof="running",False,None;raise


def prepare_upload(source,destination,admission):
    """Allowlist the index and exactly its minimized public/encrypted shards."""
    need(type(admission)is ChainManualAdmission,"trace_admission")
    src,dst=Path(source),Path(destination);_directory(src)
    index=_read_file(src/INDEX_FILE,MAX_INDEX);b=_bound(index);identity=admission.public_identity()
    need(all(b[k]==identity[k]for k in ("profile","manifest_digest","runtime_sha256","transport","recipient_sha256")),"trace_binding")
    artifacts={};shards={}
    for row in index["roles"]:
        name=row["role"]
        if row["status"]=="not_run":continue
        role=ROLE_BY_NAME.get(name);need(role is not None and row["ordinal"]==ROLE_ORDER.index(name)+1,"trace_binding")
        d=src/f'{row["ordinal"]:02d}';_directory(d)
        p=validate_public_shard(_read_file(d/PUBLIC_FILE,MAX_PUBLIC));e=_read_file(d/OWNER_FILE,MAX_ENVELOPE);_decoded(e,p)
        need(content_digest(p)==row["shard_digest"] and name not in shards,"trace_binding")
        shards[name]=p;artifacts[row["ordinal"]]=(p,e)
    validate_public_index(index,shards)
    # Role/global actual representation and denominator are bound to exact
    # owner-admitted limits rather than merely the engineering maximum.
    need(sum(r["state"]!="intent"for p in shards.values()for r in p["task"]["turns"])<=admission.route.admission.calls and
         all(sum(r["state"]!="intent"for r in p["task"]["turns"])<=admission.route.admission.role(n).model_calls for n,p in shards.items()),"trace_budget")
    dst.mkdir(mode=0o700,exist_ok=False)
    for ordinal,(p,e)in artifacts.items():
        d=dst/f'{ordinal:02d}';d.mkdir(mode=0o700)
        _sync(d/PUBLIC_FILE,p,MAX_PUBLIC);_sync(d/OWNER_FILE,e,MAX_ENVELOPE)
    _sync(dst/INDEX_FILE,index,MAX_INDEX)
    return deepcopy(index)
