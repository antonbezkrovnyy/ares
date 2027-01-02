"""Bounded typed event projection to an explicit sink: metadata only in ARES."""
import argparse
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict,dataclass
import hashlib,os,re,sqlite3,stat,sys,tempfile
from pathlib import Path
from typing import Protocol
from uuid import UUID,uuid4
from .contracts import MAX_WIRE_BYTES,canonical_json,content_digest,load_json,validate_id,validate_scope
from .contracts_schema import MAX_INT
from .domains.rules import token,version
from .runtime_flow import FlowError,_validate_result

FORMAT="ares.projection.manifest/1.0.0"
CORE="ares.projection.core/1.0.0"
MODULE="ares.projection.module/1.0.0"
SINK_FORMAT="ares.projection.local-sink/1.0.0"
_KEY=re.compile(r"[0-9a-f-]{36}-(?:core|manifest|module-[0-9a-f]{64})\.json\Z")
_DIG=re.compile(r"[0-9a-f]{64}\Z")
MAX_BYTES=32*1024*1024
class ProjectionError(ValueError):pass
def _need(ok,code):
    if not ok:raise ProjectionError("projection."+code)
def _sha(b):return hashlib.sha256(b).hexdigest()
def _digest(v):return type(v) is str and _DIG.fullmatch(v) is not None
def _id(v):return str(UUID(hex=content_digest(v)[:32],version=4))
def _key(pid,suffix):return pid+"-"+suffix+".json"
def _fsync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

@dataclass(frozen=True)
class ProjectionPolicy:
    ttl_seconds:int
    max_events:int
    max_bytes:int
    max_operations:int
    def __post_init__(self):
        _need(all(type(v) is int and 0<v<=MAX_INT for v in asdict(self).values()) and self.max_bytes<=MAX_BYTES,"policy")

class ProjectionSink(Protocol):
    """Read None only on proved absence; immutable put, exact deletion fences late writes."""
    scope:dict
    source:str
    destination_id:str
    def read(self,key:str,max_bytes:int)->bytes|None:...
    def put_once(self,key:str,body:bytes)->None:...
    def delete_exact(self,key:str,digest:str,max_bytes:int)->None:...

class LocalProjectionSink:
    """Private explicit local fixture destination, not an external vendor."""
    @classmethod
    def create(cls,root,scope,source):
        from .runtime_stand import _private_dir,_owned_file,_lock
        root=Path(root);scope=validate_scope(scope);_need(token(source),"scope")
        if root.exists():_private_dir(root);_need(not any(root.iterdir()),"sink_not_empty")
        else:root.mkdir(mode=0o700)
        _private_dir(root);fd=_lock(root,create=True)
        try:
            doc={"format":SINK_FORMAT,"scope":scope,"source":source,"destination_id":str(uuid4()),
                 "location_digest":_sha(os.fsencode(root.resolve()))}
            with os.fdopen(_owned_file(root/"sink.json",create=True),"wb") as f:
                f.write(canonical_json(doc));f.flush();os.fsync(f.fileno())
            _fsync_dir(root)
        finally:os.close(fd)
        return cls(root)
    def __init__(self,root):
        from .runtime_stand import _private_dir,_read_json,_lock
        self.root=_private_dir(Path(root));self._fd=_lock(self.root)
        try:
            d=_read_json(self.root/"sink.json",4096,private=True)
            _need(type(d) is dict and set(d)=={"format","scope","source","destination_id","location_digest"} and
                  d["format"]==SINK_FORMAT and token(d["source"]) and d["location_digest"]==_sha(os.fsencode(self.root.resolve())),"sink_identity")
            self.scope=validate_scope(d["scope"]);self.source=d["source"];self.destination_id=validate_id(d["destination_id"])
        except BaseException:self.close();raise
    def close(self):
        if self._fd is not None:os.close(self._fd);self._fd=None
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def _path(self,key):
        _need(self._fd is not None and type(key) is str and _KEY.fullmatch(key),"sink_key");return self.root/key
    def read(self,key,max_bytes):
        _need(type(max_bytes) is int and 0<max_bytes<=MAX_BYTES,"sink_size")
        try:fd=os.open(self._path(key),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        except FileNotFoundError:return None
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(fd);_need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077 and st.st_size<=max_bytes,"sink_file")
            body=f.read(max_bytes+1);_need(len(body)<=max_bytes,"sink_size");os.fsync(fd)
        _fsync_dir(self.root);return body
    def _clear_temp(self,key):
        for old in self.root.glob("."+key+".*.tmp"):
            st=old.lstat();_need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077,"sink_file");old.unlink()
    def put_once(self,key,body):
        _need(type(body) is bytes and 0<len(body)<=MAX_BYTES,"sink_size");path=self._path(key);self._clear_temp(key)
        old=self.read(key,len(body))
        if old is not None:_need(old==body,"sink_conflict");return
        fd,tmp=tempfile.mkstemp(prefix="."+key+".",suffix=".tmp",dir=self.root)
        try:
            with os.fdopen(fd,"wb") as f:f.write(body);f.flush();os.fsync(f.fileno())
            try:os.link(tmp,path)
            except FileExistsError:pass
            _need(self.read(key,len(body))==body,"sink_conflict")
        finally:os.unlink(tmp);_fsync_dir(self.root)
    def delete_exact(self,key,digest,max_bytes):
        _need(_digest(digest),"sink_digest");path=self._path(key);body=self.read(key,max_bytes)
        if body is not None:_need(_sha(body)==digest,"sink_conflict");path.unlink();_fsync_dir(self.root)
        self._clear_temp(key);_fsync_dir(self.root)

def _event_ref(e):return {"scope":e["scope"],"source":e["source"],"observation_id":e["observation_id"],
                         "revision":e["interpretation_revision"],"digest":content_digest(e)}
def _identity(e,m):
    if e["schema_version"]=="1.1.0":return {"kind":"definition","ref":m["definition_ref"]}
    return {"kind":"legacy_inline","taxonomy_ref":e["taxonomy"],"id":m["id"],"version":m["version"]}
def _paths(e,m):
    prefix=("module/"+m["id"]+"/") if e["schema_version"]=="1.1.0" else "module."
    return [prefix+k for k in m["fields"]]
def _shape(e,pin,max_bytes):
    _need(type(pin) is dict and set(pin)=={"scope","source_id","bundle_id","artifact_digest","runtime_version"} and
          pin["scope"]==e["scope"] and pin["source_id"]==e["source"] and pin["bundle_id"]==e["bundle_id"] and
          _digest(pin["bundle_id"]) and _digest(pin["artifact_digest"]) and version(pin["runtime_version"]),"event_pin")
    rev=e["interpretation_revision"];prev=e["previous_interpretation_revision"]
    _need(type(rev) is int and rev>=1 and type(e["received_at_epoch"]) is int and e["received_at_epoch"]>=0 and
          (prev is None or type(prev) is int and 1<=prev<rev),"event_identity")
    validate_id(e["observation_id"])
    native={k:v for k,v in e.items() if k not in ("interpretation_revision","previous_interpretation_revision","received_at_epoch")}
    _validate_result({"outcome":"complete","event":native,"diagnostics":[],"matched_parsers":[e["parser"]]},
                     pin,e["scope"],e["source"],e["observation_id"],max_bytes)

def _build(rows,header,policy,max_event_bytes):
    pid=header["projection_id"];core=[];groups={};events=[]
    _need(1<=len(rows)<=policy.max_events,"selection_limit")
    for row in rows:
        e,pin=row["event"],row["pin"];_shape(e,pin,max_event_bytes)
        _need(e["scope"]==header["scope"] and e["source"]==header["source"],"event_scope")
        ref=_event_ref(e);locators=[]
        record={k:deepcopy(v) for k,v in e.items() if k not in ("modules","lineage")}
        record["lineage"]={k:deepcopy(v) for k,v in e["lineage"].items() if k.startswith("core.")}
        core.append({"event_ref":ref,"record":record})
        for m in e["modules"]:
            identity=_identity(e,m);key=_key(pid,"module-"+content_digest(identity))
            mr={"event_ref":ref,"module":deepcopy(m),"lineage":{k:deepcopy(e["lineage"][k]) for k in _paths(e,m)}}
            g=groups.setdefault(key,{"format":MODULE,"projection_id":pid,"identity":identity,"rows":[]})
            _need(g["identity"]==identity,"identity_conflict");g["rows"].append(mr)
            locators.append({"identity":identity,"key":key,"row_digest":content_digest(mr)})
        events.append({"ref":ref,"pin":deepcopy(pin),"modules":locators})
    _need(len({x["ref"]["observation_id"] for x in events})==len(events),"selection_conflict")
    ck=_key(pid,"core");payloads={ck:canonical_json({"format":CORE,"projection_id":pid,"rows":core})}
    parts=[{"key":ck,"kind":"core","identity":None,"rows":len(core),"bytes":len(payloads[ck]),"digest":_sha(payloads[ck])}]
    for key,g in sorted(groups.items()):
        b=canonical_json(g);payloads[key]=b;parts.append({"key":key,"kind":"module","identity":g["identity"],"rows":len(g["rows"]),"bytes":len(b),"digest":_sha(b)})
    m={**header,"events":events,"parts":parts};mb=canonical_json(m)
    _need(all(p["bytes"]<=MAX_WIRE_BYTES for p in parts) and len(mb)<=MAX_WIRE_BYTES,"wire_limit")
    _need(sum(p["bytes"] for p in parts)+len(mb)<=policy.max_bytes,"byte_limit")
    return m,payloads

class ProjectionService:
    def __init__(self,flow,journal_path,scope,source,sink,policy,*,authorize):
        from .runtime_stand import _owned_file
        from .sqlite_file_identity import private_sqlite_stat
        self.flow=flow;self.scope=validate_scope(scope);self.source=source;self.sink=sink;self.policy=policy;self.authorize=authorize
        # V2 auto retirement must not race a separately journaled source ref.
        from .runtime_delivery_horizon import policy_for
        _need(policy_for(flow.db,canonical_json(self.scope),source) is None,"delivery_horizon_incompatible")
        _need(token(source) and sink.scope==self.scope and sink.source==source and isinstance(policy,ProjectionPolicy) and
              policy.max_events<=flow.policy.max_batch and callable(authorize),"authority")
        validate_id(sink.destination_id);self.key=canonical_json(self.scope).decode();path=Path(journal_path)
        try:os.close(_owned_file(path,create=True))
        except FileExistsError:private_sqlite_stat(path,writable=True)
        for suffix in ("-wal","-shm","-journal"):
            side=Path(str(path)+suffix)
            try:private_sqlite_stat(side,writable=True)
            except FileNotFoundError:pass
        self.db=sqlite3.connect(path,isolation_level=None,timeout=10);self.db.row_factory=sqlite3.Row
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS projection_ops(scope TEXT,source TEXT,operation TEXT,body TEXT NOT NULL,
            digest TEXT NOT NULL,state TEXT NOT NULL,reason TEXT,confirmed_at INTEGER,expired_at INTEGER,
            PRIMARY KEY(scope,source,operation))""")
    def close(self):self.db.close()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    @contextmanager
    def _tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:yield;self.db.commit()
        except BaseException:self.db.rollback();raise
    def _allow(self,action,meta):
        try:allowed=self.authorize(action,deepcopy(meta))
        except Exception:allowed=False
        _need(allowed is True,"denied")
    def _lookup(self,op,required=True):
        validate_id(op);row=self.db.execute("SELECT * FROM projection_ops WHERE scope=? AND source=? AND operation=?",(self.key,self.source,op)).fetchone()
        if row is None:_need(not required,"not_prepared");return None,None
        m=load_json(row["body"])
        _need(row["state"] in ("prepared","partial","confirmed","expiry_pending","expired") and
              content_digest(m)==row["digest"] and m["scope"]==self.scope and m["source"]==self.source and m["operation_id"]==op and
              m["format"]==FORMAT and m["destination_id"]==self.sink.destination_id and m["policy"]==asdict(self.policy),"operation_conflict")
        return row,m
    def _receipt(self,row,m):
        return {"format":FORMAT,"scope":self.scope,"source":self.source,"operation_id":m["operation_id"],"projection_id":m["projection_id"],
                "destination_id":self.sink.destination_id,"manifest_digest":row["digest"],"state":row["state"],"reason":row["reason"],
                "events":len(m["events"]),"parts":len(m["parts"]),"expires_at":m["expires_at"],
                "retention_elapsed":self.flow._now()>=m["expires_at"],"confirmed_at":row["confirmed_at"],"expired_at":row["expired_at"]}
    def prepare(self,operation_id,observation_ids=None):
        validate_id(operation_id)
        if observation_ids is not None:
            _need(type(observation_ids) in (list,tuple) and 1<=len(observation_ids)<=self.policy.max_events,"selection_limit")
            for oid in observation_ids:validate_id(oid)
            _need(len(set(observation_ids))==len(observation_ids),"selection_conflict")
        sel=sorted(observation_ids) if observation_ids is not None else None;now=self.flow._now()
        _need(0<=now<=MAX_INT-self.policy.ttl_seconds,"policy")
        with self._tx():
            h={"format":FORMAT,"scope":self.scope,"source":self.source,"operation_id":operation_id,"destination_id":self.sink.destination_id,
               "policy":asdict(self.policy),"selection":sel,"projection_id":_id([FORMAT,self.scope,self.source,self.sink.destination_id,operation_id]),
               "created_at":now,"expires_at":now+self.policy.ttl_seconds}
            self._allow("prepare",h);row,old=self._lookup(operation_id,False)
            if row is not None:_need(old["selection"]==sel,"operation_conflict");return self._receipt(row,old)
            count=self.db.execute("SELECT count(*) FROM projection_ops WHERE scope=? AND source=?",(self.key,self.source)).fetchone()[0]
            _need(count<self.policy.max_operations,"operation_limit")
            records=self.flow.projection_snapshot(self.scope,self.source,max_events=self.policy.max_events,observation_ids=sel)
            m,_=_build(records,h,self.policy,self.flow.policy.max_event_bytes)
            self.db.execute("INSERT INTO projection_ops VALUES(?,?,?,?,?,'prepared',NULL,NULL,NULL)",
                (self.key,self.source,operation_id,canonical_json(m).decode(),content_digest(m)))
            return self._receipt(self._lookup(operation_id)[0],m)
    def status(self,op):
        row,m=self._lookup(op);self._allow("status",m);return self._receipt(row,m)
    def manifest(self,op):
        row,m=self._lookup(op);self._allow("manifest",m);return {"manifest":m,"receipt":self._receipt(row,m)}
    def _live(self,m):_need(self.flow._now()<m["expires_at"],"expired")
    def _read(self,key,max_bytes):
        try:return self.sink.read(key,max_bytes)
        except Exception:raise ProjectionError("projection.sink_unreadable") from None
    def _read_parts(self,m):
        parts={};missing=[]
        for p in m["parts"]:
            b=self._read(p["key"],p["bytes"])
            if b is None:missing.append(p);continue
            _need(type(b) is bytes and len(b)==p["bytes"] and _sha(b)==p["digest"],"part_conflict")
            d=load_json(b);_need(canonical_json(d)==b and type(d) is dict and type(d.get("rows")) is list and len(d["rows"])==p["rows"],"part_shape")
            parts[p["key"]]=d
        return parts,missing
    def _reconstruct(self,m,parts):
        pid=m["projection_id"];ck=_key(pid,"core");core=parts.get(ck);events=m["events"]
        _need(type(core) is dict and set(core)=={"format","projection_id","rows"} and core["format"]==CORE and core["projection_id"]==pid and len(core["rows"])==len(events),"incomplete")
        mods={};descs={p["key"]:p for p in m["parts"]}
        for k,p in parts.items():
            if k==ck:continue
            _need(descs[k]["kind"]=="module" and set(p)=={"format","projection_id","identity","rows"} and p["format"]==MODULE and p["projection_id"]==pid and
                  p["identity"]==descs[k]["identity"] and k==_key(pid,"module-"+content_digest(p["identity"])),"part_shape")
            for row in p["rows"]:
                _need(type(row) is dict and set(row)=={"event_ref","module","lineage"},"part_shape");ident=(k,content_digest(row))
                _need(ident not in mods,"part_duplicate");mods[ident]=row
        result=[]
        for expected,crow in zip(events,core["rows"]):
            _need(type(crow) is dict and set(crow)=={"event_ref","record"} and crow["event_ref"]==expected["ref"],"event_identity")
            e=deepcopy(crow["record"])
            _need(type(e) is dict and "modules" not in e and type(e.get("lineage")) is dict and all(k.startswith("core.") for k in e["lineage"]),"part_shape")
            e["modules"]=[]
            for loc in expected["modules"]:
                row=mods.pop((loc["key"],loc["row_digest"]),None);_need(row is not None and row["event_ref"]==expected["ref"],"incomplete")
                _need(_identity(e,row["module"])==loc["identity"]==descs[loc["key"]]["identity"] and set(row["lineage"])==set(_paths(e,row["module"])) and not set(e["lineage"]).intersection(row["lineage"]),"module_identity")
                e["modules"].append(deepcopy(row["module"]));e["lineage"].update(row["lineage"])
            _need(_event_ref(e)==expected["ref"],"event_digest");_shape(e,expected["pin"],self.flow.policy.max_event_bytes)
            _need(e["scope"]==self.scope and e["source"]==self.source,"event_scope");result.append(e)
        _need(not mods,"unbound_module_rows");return result
    def _write(self,m,key,body):
        self._live(m);self._allow("publish",m);old=self._read(key,len(body))
        if old is not None:_need(old==body,"sink_conflict");return
        try:self.sink.put_once(key,body)
        except Exception:pass # exact readback, never a second send
        _need(self._read(key,len(body))==body,"write_unconfirmed")
    def _set(self,op,state,reason=None,confirmed=False,expired=False):
        with self._tx():
            row,m=self._lookup(op)
            if row["state"]=="expired" or row["state"]=="confirmed" and state=="partial":return self._receipt(row,m)
            self.db.execute("""UPDATE projection_ops SET state=?,reason=?,confirmed_at=coalesce(confirmed_at,?),expired_at=coalesce(expired_at,?)
                WHERE scope=? AND source=? AND operation=?""",(state,reason,self.flow._now() if confirmed else None,self.flow._now() if expired else None,self.key,self.source,op))
            return self._receipt(self._lookup(op)[0],m)
    def publish(self,op):
        row,m=self._lookup(op);self._live(m);self._allow("publish",m);_need(row["state"] in ("prepared","partial","confirmed"),"expired")
        mk=_key(m["projection_id"],"manifest");mb=canonical_json(m)
        try:
            existing=self._read(mk,len(mb))
            if existing is not None:_need(existing==mb,"manifest_conflict")
            parts,missing=self._read_parts(m)
            if row["state"]=="confirmed":
                _need(existing==mb and not missing,"incomplete");self._reconstruct(m,parts);return self._receipt(row,m)
            if missing:
                _need(existing is None,"incomplete")
                refs=[[e["ref"]["observation_id"],e["ref"]["revision"]] for e in m["events"]]
                rows=self.flow.projection_snapshot(self.scope,self.source,max_events=self.policy.max_events,exact_refs=refs)
                rebuilt,payloads=_build(rows,{k:v for k,v in m.items() if k not in ("events","parts")},self.policy,self.flow.policy.max_event_bytes)
                _need(rebuilt==m,"source_changed")
                for p in missing:self._write(m,p["key"],payloads[p["key"]])
                parts,missing=self._read_parts(m)
            _need(not missing,"incomplete");self._reconstruct(m,parts)
            self._write(m,mk,mb);_need(self._read(mk,len(mb))==mb,"write_unconfirmed");self._live(m)
            return self._set(op,"confirmed",confirmed=True)
        except FlowError:
            if row["state"]=="confirmed":raise ProjectionError("projection.incomplete") from None
            return self._set(op,"partial","projection.source_unavailable")
        except ProjectionError as e:
            if row["state"]=="confirmed" or str(e) in ("projection.expired","projection.denied"):raise
            return self._set(op,"partial",str(e))
        except Exception:
            if row["state"]=="confirmed":raise ProjectionError("projection.incomplete") from None
            return self._set(op,"partial","projection.readback_failed")
    def read(self,op):
        row,m=self._lookup(op);self._live(m);self._allow("read",m);_need(row["state"]=="confirmed","incomplete")
        try:
            mb=canonical_json(m);_need(self._read(_key(m["projection_id"],"manifest"),len(mb))==mb,"incomplete")
            parts,missing=self._read_parts(m);_need(not missing,"incomplete");result=self._reconstruct(m,parts);self._live(m);return result
        except ProjectionError:raise
        except Exception:raise ProjectionError("projection.incomplete") from None
    def expire(self,op):
        row,m=self._lookup(op);self._allow("expire",m);_need(self.flow._now()>=m["expires_at"],"not_expired")
        if row["state"]=="expired":return self._receipt(row,m)
        self._set(op,"expiry_pending");mb=canonical_json(m)
        targets=[(_key(m["projection_id"],"manifest"),_sha(mb),len(mb))]+[(p["key"],p["digest"],p["bytes"]) for p in m["parts"]]
        for key,digest,size in targets:
            self._allow("expire",m)
            try:self.sink.delete_exact(key,digest,size);_need(self._read(key,size) is None,"deletion_unconfirmed")
            except Exception:return self._set(op,"expiry_pending","projection.deletion_unconfirmed")
        return self._set(op,"expired",expired=True)
    def expire_due(self,*,limit):
        _need(type(limit) is int and 1<=limit<=self.policy.max_operations,"operation_limit")
        self._allow("expire_due",{"scope":self.scope,"source":self.source,"destination_id":self.sink.destination_id})
        rows=self.db.execute("""SELECT operation FROM projection_ops WHERE scope=? AND source=? AND state!='expired'
            AND json_extract(body,'$.destination_id')=? AND json_extract(body,'$.expires_at')<=? AND json_extract(body,'$.policy')=?
            ORDER BY rowid LIMIT ?""",(self.key,self.source,self.sink.destination_id,self.flow._now(),canonical_json(asdict(self.policy)).decode(),limit)).fetchall()
        return [self.expire(r[0]) for r in rows]

def main(argv=None):
    from .runtime_stand import RuntimeStand,StandError
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--root",required=True,type=Path);p.add_argument("--runtime",type=Path);p.add_argument("--sink",required=True,type=Path)
    p.add_argument("--authorize-local-projection",action="store_true");p.add_argument("--policy",type=Path);p.add_argument("--policy-sha256")
    sub=p.add_subparsers(dest="command",required=True);sub.add_parser("init-sink")
    for name in ("prepare","publish","status","manifest","read","expire"):
        q=sub.add_parser(name);q.add_argument("--operation-id",required=True)
        if name=="prepare":q.add_argument("--observation-id",action="append")
    sub.add_parser("expire-due").add_argument("--limit",type=int,required=True)
    a=p.parse_args(argv)
    try:
        _need(a.authorize_local_projection is True,"denied")
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
            _need(not a.sink.resolve().is_relative_to(stand.root.resolve()),"sink_must_be_separate")
            if a.command=="init-sink":
                with LocalProjectionSink.create(a.sink,stand.scope,stand.source) as sink:
                    result={"scope":sink.scope,"source":sink.source,"destination_id":sink.destination_id}
            else:
                _need(a.policy is not None and _digest(a.policy_sha256),"policy")
                fd=os.open(a.policy,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                with os.fdopen(fd,"rb") as f:_need(stat.S_ISREG(os.fstat(fd).st_mode),"policy");b=f.read(4097)
                _need(len(b)<=4096 and _sha(b)==a.policy_sha256,"policy");policy=ProjectionPolicy(**load_json(b))
                with LocalProjectionSink(a.sink) as sink,ProjectionService(stand.flow,stand.root/"projections.db",stand.scope,stand.source,sink,policy,
                    authorize=lambda action,m:m["scope"]==stand.scope and m["source"]==stand.source and m["destination_id"]==sink.destination_id) as svc:
                    if a.command=="prepare":result=svc.prepare(a.operation_id,a.observation_id)
                    elif a.command=="expire-due":result={"receipts":svc.expire_due(limit=a.limit)}
                    else:result=getattr(svc,a.command)(a.operation_id)
            sys.stdout.buffer.write(canonical_json(result)+b"\n")
            return 1 if isinstance(result,dict) and (result.get("state") in ("partial","expiry_pending") or any(r["state"]=="expiry_pending" for r in result.get("receipts",[]))) else 0
    except (ProjectionError,FlowError,StandError) as e:sys.stdout.buffer.write(canonical_json({"error":str(e)})+b"\n")
    except Exception:sys.stdout.buffer.write(b'{"error":"projection.failed_closed"}\n')
    return 1

if __name__=="__main__":raise SystemExit(main())
