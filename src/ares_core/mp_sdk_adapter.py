"""Explicit offline MP SIEM 28.0 subprocess adapter.

No XP interpreter, downloads, credential inheritance or product import.
Scripted fixture output uses a distinct non-official receipt format.
"""
from __future__ import annotations
import argparse,hashlib,json,os,re,selectors,signal,stat,subprocess,sys,tempfile,time
from copy import deepcopy
from dataclasses import asdict,dataclass
from decimal import Decimal
from pathlib import Path
from .contracts import MAX_WIRE_BYTES,canonical_json,content_digest,load_json

RECEIPT="ares.mp-siem-xp-sdk-receipt/1.0.0"
FIXTURE="ares.mp-siem-xp-sdk-fixture-receipt/1.0.0"
_DIG=re.compile(r"[a-f0-9]{64}\Z")
_CASE=re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
_FIELD=re.compile(r"[a-z][a-z0-9_.-]{0,95}\Z")
_VERSION=re.compile(r"[ -~]{1,128}\Z")
_STATS=[re.compile(p,re.MULTILINE) for p in (
    r"^Normalized:\s+([0-9]+) \([0-9]+(?:\.[0-9]+)?%\)\r?$",
    r"^Not normalized:\s+([0-9]+) \([0-9]+(?:\.[0-9]+)?%\)\r?$",r"^Total:\s+([0-9]+)\r?$")]
_UTC_ZERO=re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})\.0+Z\Z")
_ENV=frozenset(("PATH","DOTNET_ROOT","WINEPREFIX","WINEDEBUG","WINEDLLOVERRIDES","DOTNET_ReadyToRun",
              "COMPlus_ReadyToRun","LANG","LC_ALL","TZ","LD_LIBRARY_PATH"))
# Kernel file limits before exec. No shell or caller-supplied executable code.
_LAUNCHER="""import os,resource,sys
n=int(sys.argv[1]);resource.setrlimit(resource.RLIMIT_FSIZE,(n,n))
resource.setrlimit(resource.RLIMIT_CORE,(0,0));os.umask(0o077)
os.execve(sys.argv[2],sys.argv[2:],os.environ)
"""
class SDKError(ValueError):pass
def _need(ok,reason):
    if not ok:raise SDKError("mp_sdk."+reason)
def _sha(data):return hashlib.sha256(data).hexdigest()
def _digest(v):return type(v) is str and _DIG.fullmatch(v) is not None

@dataclass(frozen=True)
class SDKLimits:
    timeout_seconds:int
    overall_timeout_seconds:int
    max_cases:int
    max_formula_bytes:int
    max_raw_bytes:int
    max_graph_bytes:int
    max_support_file_bytes:int
    max_support_total_bytes:int
    max_support_files:int
    max_output_bytes:int
    max_stderr_bytes:int
    def __post_init__(self):
        _need(all(type(v) is int and 0<v<=(1<<53)-1 for v in asdict(self).values()) and
              self.timeout_seconds<=self.overall_timeout_seconds and self.max_output_bytes<=MAX_WIRE_BYTES and
              self.max_stderr_bytes<=MAX_WIRE_BYTES and self.max_graph_bytes<=128*1024*1024,"limits")

@dataclass(frozen=True)
class SDKConfig:
    rcc:Path
    normalizer_cli:Path
    taxonomy:Path
    schema:Path
    knowledge_base:Path
    appendix:Path|None
    macros:Path|None
    support_roots:tuple[Path,...]
    environment:tuple[tuple[str,str],...]
    rcc_version:str
    normalizer_cli_version:str
    limits:SDKLimits
    mode:str="official"
    product_version:str="28.0"
    def __post_init__(self):
        _need(self.product_version=="28.0" and self.mode in ("official","scripted_fixture") and type(self.limits) is SDKLimits,"profile")
        _need(all(type(s) is str and _VERSION.fullmatch(s) for s in (self.rcc_version,self.normalizer_cli_version)),"version")
        paths=(self.rcc,self.normalizer_cli,self.taxonomy,self.schema,self.knowledge_base,*(p for p in (self.appendix,self.macros) if p is not None))
        _need(type(self.support_roots) is tuple and all(isinstance(p,Path) and p.is_absolute() for p in (*paths,*self.support_roots)),"paths")
        _need(self.rcc.name in ("rcc","rcc.exe") and self.normalizer_cli.name in ("normalizer-cli","normalizer-cli.exe") and self.rcc!=self.normalizer_cli,"executables")
        _need(type(self.environment) is tuple and all(type(p) is tuple and len(p)==2 and type(p[0]) is str and p[0] in _ENV and
              type(p[1]) is str and 0<len(p[1])<=4096 and not any(c in p[1] for c in ("\x00","\r","\n")) for p in self.environment),"environment")
        env=dict(self.environment);_need(len(env)==len(self.environment),"environment")
        for name in ("PATH","LD_LIBRARY_PATH","DOTNET_ROOT","WINEPREFIX"):
            if name in env:
                paths=env[name].split(os.pathsep) if name in ("PATH","LD_LIBRARY_PATH") else [env[name]]
                _need(all(Path(p).is_absolute() for p in paths),"environment")
        _need(len(set(self.support_roots))==len(self.support_roots),"paths")

class _Budget:
    def __init__(self,limits):
        self.limits=limits;self.deadline=time.monotonic()+limits.overall_timeout_seconds;self.files=0;self.bytes=0
    def remaining(self):
        left=self.deadline-time.monotonic();_need(left>0,"timeout_overall");return left

def _stat(path,kind):
    try:s=path.lstat()
    except OSError:raise SDKError("mp_sdk.path_unavailable") from None
    valid=stat.S_ISREG(s.st_mode) if kind=="file" else stat.S_ISDIR(s.st_mode)
    _need(valid and not (s.st_mode&0o022),"path_unsafe")
    return s

def _file_hash(path,budget,execute=False):
    s=_stat(path,"file")
    if execute:_need(s.st_size>0 and bool(s.st_mode&0o111) and os.access(path,os.X_OK),"executable")
    _need(s.st_size<=budget.limits.max_support_file_bytes,"support_size")
    budget.files+=1;budget.bytes+=s.st_size
    _need(budget.files<=budget.limits.max_support_files and budget.bytes<=budget.limits.max_support_total_bytes,"support_budget")
    def identity(x):return x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns
    h=hashlib.sha256()
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            _need(identity(os.fstat(fd))==identity(s),"support_changed");count=0
            while chunk:=f.read(262144):
                budget.remaining();count+=len(chunk);_need(count<=s.st_size,"support_changed");h.update(chunk)
            _need(count==s.st_size and identity(os.fstat(fd))==identity(s),"support_changed")
    except OSError:raise SDKError("mp_sdk.path_unavailable") from None
    return h.hexdigest()

def _tree(path,budget):
    if path is None:return []
    if stat.S_ISREG(path.lstat().st_mode):return [{"path":path.name,"sha256":_file_hash(path,budget)}]
    _stat(path,"dir");entries=[]
    for directory,dirs,files in os.walk(path,followlinks=False):
        budget.remaining();directory=Path(directory);_stat(directory,"dir")
        for name in sorted(dirs):_stat(directory/name,"dir")
        for name in sorted(files):
            f=directory/name;entries.append({"path":f.relative_to(path).as_posix(),"sha256":_file_hash(f,budget)})
    return sorted(entries,key=lambda e:e["path"])

def _inspect(cfg,budget):
    try:
        if cfg.macros is not None:_stat(cfg.macros,"dir")
        binding={"product_version":cfg.product_version,"rcc_sha256":_file_hash(cfg.rcc,budget,True),
                 "normalizer_cli_sha256":_file_hash(cfg.normalizer_cli,budget,True),"taxonomy_sha256":_file_hash(cfg.taxonomy,budget),
                 "schema_sha256":_file_hash(cfg.schema,budget),"appendix_sha256":_file_hash(cfg.appendix,budget) if cfg.appendix is not None else None,
                 "macros_digest":content_digest(_tree(cfg.macros,budget)),"rcc_version":cfg.rcc_version,"normalizer_cli_version":cfg.normalizer_cli_version}
        kb=content_digest(_tree(cfg.knowledge_base,budget))
        support=[{"path":str(p),"digest":content_digest(_tree(p,budget))} for p in cfg.support_roots]
    except OSError:raise SDKError("mp_sdk.path_unavailable") from None
    install={"mode":cfg.mode,"binding":binding,"knowledge_base_digest":kb,"support_roots":support,
             "paths":{k:str(getattr(cfg,k)) if getattr(cfg,k) is not None else None for k in
                 ("rcc","normalizer_cli","taxonomy","schema","knowledge_base","appendix","macros")},
             "environment":dict(cfg.environment),"limits":asdict(cfg.limits)}
    return {"mode":cfg.mode,"sdk_binding":binding,"sdk_binding_digest":content_digest(binding),
            "installation_digest":content_digest(install),"knowledge_base_digest":kb,"versions_observed":False,"external_acceptance":"not_run"}

def inspect_installation(config):
    """Explicit hash-only local inspection; expected versions not yet observed."""
    _need(type(config) is SDKConfig,"config");return _inspect(config,_Budget(config.limits))

def _file(path,limit,missing=False):
    try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError:
        if missing:return b""
        raise SDKError("mp_sdk.artifact_missing") from None
    except OSError:raise SDKError("mp_sdk.artifact_unreadable") from None
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(fd);_need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_size<=limit,"artifact_size")
        b=f.read(limit+1);_need(len(b)<=limit,"artifact_size");return b
def _pairs(items):
    out={}
    for k,v in items:_need(k not in out,"json_duplicate");out[k]=v
    return out
def _nonfinite(_):raise SDKError("mp_sdk.json_nonfinite")
def _json(data):
    try:return json.loads(data.decode("utf-8","strict"),object_pairs_hook=_pairs,parse_float=Decimal,parse_constant=_nonfinite)
    except SDKError:raise
    except (ValueError,UnicodeError,ArithmeticError,RecursionError):raise SDKError("mp_sdk.json_invalid") from None
def _stats(stderr):
    try:s=stderr.decode("utf-8","strict")
    except UnicodeError:raise SDKError("mp_sdk.statistics_invalid") from None
    vals=[p.findall(s) for p in _STATS];_need(all(len(v)==1 and len(v[0])<=9 for v in vals),"statistics_invalid")
    n,r,t=(int(v[0]) for v in vals);_need(t==1 and n+r==1,"statistics_invalid");return n
def _project(event,fields):
    out={k:deepcopy(event[k]) for k in fields if k in event}
    if type(out.get("time")) is str:
        m=_UTC_ZERO.fullmatch(out["time"])
        if m:out["time"]=m.group(1)+"Z" # lossless UTC seconds representation
    # Missing/null distinct, no guessed nested fields or numeric coercion.
    try:canonical_json(out)
    except ValueError:raise SDKError("mp_sdk.projection_invalid") from None
    return out

class LocalSDKAdapter:
    """Trusted local port; OS-level offline isolation is prerequisite."""
    def __init__(self,config,*,approved_installation_digest,authorize):
        _need(type(config) is SDKConfig and _digest(approved_installation_digest) and callable(authorize),"authorization")
        self.config=config;self.approved=approved_installation_digest;self.authorize=authorize;self.last_report=None
    def _check(self,binding,budget):
        b=_Budget(budget.limits);b.deadline=budget.deadline;actual=_inspect(self.config,b)
        _need(actual["installation_digest"]==self.approved and actual["sdk_binding"]==binding,"binding_changed");return actual
    def _process(self,argv,*,cwd,stdin_path,limit,budget,stage):
        _need(os.name=="posix" and argv[0] in (str(self.config.rcc),str(self.config.normalizer_cli)),"platform")
        deadline=time.monotonic()+min(budget.remaining(),budget.limits.timeout_seconds)
        env=dict(self.config.environment);env["HOME"]=str(cwd);env["TMPDIR"]=str(cwd)
        command=[sys.executable,"-I","-S","-c",_LAUNCHER,str(limit),*argv]
        source=open(stdin_path,"rb") if stdin_path is not None else None
        proc=None;sel=selectors.DefaultSelector();data={"stdout":bytearray(),"stderr":bytearray()};start=time.monotonic()
        try:
            proc=subprocess.Popen(command,cwd=cwd,env=env,stdin=source or subprocess.DEVNULL,stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,close_fds=True,shell=False,start_new_session=True)
            for name in ("stdout","stderr"):
                fd=getattr(proc,name);os.set_blocking(fd.fileno(),False);sel.register(fd,selectors.EVENT_READ,name)
            while sel.get_map():
                left=deadline-time.monotonic();_need(left>0,"timeout_"+stage)
                for k,_ in sel.select(min(left,0.05)):
                    chunk=os.read(k.fileobj.fileno(),65536)
                    if not chunk:sel.unregister(k.fileobj);continue
                    cap=self.config.limits.max_output_bytes if k.data=="stdout" else self.config.limits.max_stderr_bytes
                    _need(len(data[k.data])+len(chunk)<=cap,"process_output_limit");data[k.data].extend(chunk)
            # Observe exit before reap, then terminate remaining child group.
            while True:
                left=deadline-time.monotonic();_need(left>0,"timeout_"+stage)
                if os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOWAIT|os.WNOHANG) is not None:break
                time.sleep(min(left,0.01))
            try:os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            code=proc.wait(timeout=1)
            self.last_report["processes"].append({"stage":stage,"exit_code":code,"stdout_bytes":len(data["stdout"]),
                "stderr_bytes":len(data["stderr"]),"stdout_sha256":_sha(data["stdout"]),"stderr_sha256":_sha(data["stderr"]),
                "elapsed_ms":int((time.monotonic()-start)*1000)})
            _need(code==0,"process_"+stage+"_failed")
            return bytes(data["stdout"]),bytes(data["stderr"])
        except OSError:raise SDKError("mp_sdk.process_"+stage+"_failed") from None
        finally:
            sel.close()
            if source is not None:source.close()
            if proc is not None:
                if proc.returncode is None:
                    try:os.killpg(proc.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    try:proc.wait(timeout=1)
                    except subprocess.TimeoutExpired:raise SDKError("mp_sdk.process_cleanup") from None
                for stream in (proc.stdout,proc.stderr):
                    if stream is not None:stream.close()
    def _inputs(self,formula,inputs,fields):
        lim=self.config.limits;_need(type(formula) is str and bool(formula) and "\x00" not in formula,"formula")
        try:fb=formula.encode("utf-8","strict")
        except UnicodeError:raise SDKError("mp_sdk.formula") from None
        _need(len(fb)<=lim.max_formula_bytes and type(inputs) is list and 1<=len(inputs)<=lim.max_cases,"bounds")
        rows=[];ids=set()
        for r in inputs:
            _need(type(r) is dict and set(r)=={"id","raw_sha256","raw"} and type(r["id"]) is str and _CASE.fullmatch(r["id"]) and
                 r["id"] not in ids and type(r["raw"]) is str and bool(r["raw"]) and not any(c in r["raw"] for c in ("\r","\n","\x00")) and
                 _digest(r["raw_sha256"]),"evidence")
            try:raw=r["raw"].encode("utf-8","strict")
            except UnicodeError:raise SDKError("mp_sdk.evidence") from None
            _need(len(raw)<=lim.max_raw_bytes and _sha(raw)==r["raw_sha256"],"evidence")
            rows.append((r["id"],r["raw_sha256"],r["raw"],raw));ids.add(r["id"])
        # Export candidate verifier has already checked vendor target fields.
        # This adapter projects only direct, bounded names; no expressions.
        _need(type(fields) is list and 1<=len(fields)<=64 and all(type(f) is str and _FIELD.fullmatch(f) for f in fields)
              and fields==sorted(set(fields)),"projection_fields")
        return fb,rows,deepcopy(fields)
    def compile_and_replay(self,*,sdk_binding,formula,inputs,projection_fields):
        budget=_Budget(self.config.limits)
        self.last_report={"mode":self.config.mode,"status":"not_run","external_acceptance":"not_run","processes":[]}
        try:
            fb,rows,fields=self._inputs(formula,inputs,projection_fields)
            meta={"mode":self.config.mode,"installation_digest":self.approved,"sdk_binding_digest":content_digest(sdk_binding),
                  "formula_sha256":_sha(fb),"case_count":len(rows)}
            try:allowed=self.authorize(deepcopy(meta))
            except Exception:allowed=False
            _need(allowed is True,"authorization");snap=self._check(sdk_binding,budget);lim=self.config.limits
            self.last_report.update(installation_digest=self.approved,sdk_binding_digest=snap["sdk_binding_digest"],formula_sha256=meta["formula_sha256"])
            with tempfile.TemporaryDirectory(prefix="ares-mp-sdk-") as temp:
                root=Path(temp)
                for exe,stage,expected in ((self.config.rcc,"rcc_version",self.config.rcc_version),
                                           (self.config.normalizer_cli,"normalizer_version",self.config.normalizer_cli_version)):
                    out,_=self._process([str(exe),"--version"],cwd=root,stdin_path=None,limit=lim.max_graph_bytes,budget=budget,stage=stage)
                    try:v=out.decode("utf-8","strict").strip()
                    except UnicodeError:raise SDKError("mp_sdk.version") from None
                    _need(v==expected and _VERSION.fullmatch(v),"version_mismatch")
                self.last_report["versions_observed"]=True;self._check(sdk_binding,budget)
                work=root/"compile";work.mkdir(mode=0o700);form=work/"formula.xp";form.write_bytes(fb)
                graph=work/"formulas_graph.json";appendix=self.config.appendix
                if appendix is None:appendix=work/"appendix.xp";appendix.write_bytes(b"")
                args=[str(self.config.rcc),"--lang=normalization","--taxonomy="+str(self.config.taxonomy),
                      "--schema="+str(self.config.schema),"--formula-appendix="+str(appendix),str(form),"--output="+str(graph)]
                if self.config.macros is not None:args.append("--lib-path="+str(self.config.macros))
                self._process(args,cwd=work,stdin_path=None,limit=lim.max_graph_bytes,budget=budget,stage="compile")
                graph_bytes=_file(graph,lim.max_graph_bytes);_need(bool(graph_bytes) and type(_json(graph_bytes)) in (dict,list),"graph_invalid")
                gh=_sha(graph_bytes);_need(_file(form,lim.max_formula_bytes)==fb,"formula_changed");self._check(sdk_binding,budget)
                observed=[]
                for index,(cid,rh,raw,rb) in enumerate(rows):
                    _need(_sha(_file(graph,lim.max_graph_bytes))==gh,"graph_changed")
                    case=root/("case-%06d"%index);case.mkdir(mode=0o700);wire=case/"input.txt";wire.write_bytes(rb+b"\n");rejected=case/"rejected.json"
                    cmd=[str(self.config.normalizer_cli),"--raw","--mime=text/plain","--stat","--not-norm="+str(rejected),str(graph)]
                    out,stderr=self._process(cmd,cwd=case,stdin_path=wire,limit=lim.max_output_bytes,budget=budget,stage="replay")
                    n=_stats(stderr);bad=_file(rejected,lim.max_output_bytes,True)
                    if n:_need(bool(out.strip()) and not bad.strip(),"output_cardinality");event=_json(out)
                    else:_need(not out.strip() and bool(bad.strip()),"rejection_unproven");event=_json(bad)
                    _need(type(event) is dict and type(event.get("body")) is str and event["body"]==raw,"body_mismatch")
                    _need(_sha(_file(graph,lim.max_graph_bytes))==gh,"graph_changed")
                    observed.append({"id":cid,"raw_sha256":rh,"event_count":int(n),"actual":_project(event,fields) if n else None})
                self._check(sdk_binding,budget);budget.remaining()
                receipt={"format":RECEIPT if self.config.mode=="official" else FIXTURE,"sdk_binding_digest":snap["sdk_binding_digest"],
                    "formula_sha256":_sha(fb),"graph_sha256":gh,"compiled":True,"cases":observed}
                _need(len(canonical_json(receipt))<=MAX_WIRE_BYTES,"receipt_limit")
                self.last_report.update(status="official_processes_completed" if self.config.mode=="official" else "scripted_fixture_completed",graph_sha256=gh)
                return receipt
        except SDKError as e:self.last_report.update(status="failed",reason=str(e));raise
        except Exception:self.last_report.update(status="failed",reason="mp_sdk.failed_closed");raise SDKError("mp_sdk.failed_closed") from None

def _approved_file(path,digest,*,private=False):
    _need(_digest(digest),"authorization")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(fd);_need(stat.S_ISREG(st.st_mode) and st.st_size<=MAX_WIRE_BYTES and
            (not private or st.st_uid==os.getuid() and not st.st_mode&0o077),"path_unsafe");b=f.read(MAX_WIRE_BYTES+1)
    _need(len(b)<=MAX_WIRE_BYTES and _sha(b)==digest,"authorization");return load_json(b)
def config_document(doc):
    fields={"product_version","rcc","normalizer_cli","taxonomy","schema","knowledge_base","appendix","macros","support_roots",
            "environment","rcc_version","normalizer_cli_version","limits"}
    _need(type(doc) is dict and set(doc)==fields and type(doc["environment"]) is dict and type(doc["support_roots"]) is list and type(doc["limits"]) is dict,"config")
    kw=deepcopy(doc)
    for name in ("rcc","normalizer_cli","taxonomy","schema","knowledge_base","appendix","macros"):
        v=kw[name];_need(type(v) is str and bool(v) or v is None and name in ("appendix","macros"),"paths")
        if v is not None:kw[name]=Path(v)
    _need(all(type(v) is str for v in kw["support_roots"]),"paths")
    kw["support_roots"]=tuple(Path(v) for v in kw["support_roots"]);kw["environment"]=tuple(sorted(kw["environment"].items()));kw["limits"]=SDKLimits(**kw["limits"])
    return SDKConfig(**kw)
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--config",required=True,type=Path);p.add_argument("--config-sha256",required=True)
    sub=p.add_subparsers(dest="command",required=True);sub.add_parser("inspect")
    v=sub.add_parser("verify");v.add_argument("--candidate",required=True,type=Path);v.add_argument("--candidate-sha256",required=True)
    v.add_argument("--approve-candidate-id",required=True);v.add_argument("--approve-binding-digest",required=True)
    v.add_argument("--approve-installation-digest",required=True);v.add_argument("--authorize-offline-sdk",action="store_true")
    a=p.parse_args(argv);adapter=None
    try:
        cfg=config_document(_approved_file(a.config,a.config_sha256));snap=inspect_installation(cfg)
        if a.command=="inspect":result=snap
        else:
            _need(a.authorize_offline_sdk and snap["installation_digest"]==a.approve_installation_digest and snap["sdk_binding_digest"]==a.approve_binding_digest,"authorization")
            from .mp_xp_export import verify_official_sdk
            adapter=LocalSDKAdapter(cfg,approved_installation_digest=a.approve_installation_digest,authorize=lambda _:a.authorize_offline_sdk)
            result=verify_official_sdk(_approved_file(a.candidate,a.candidate_sha256,private=True),snap["sdk_binding"],adapter,
                approved_binding_digest=a.approve_binding_digest,approved_candidate_id=a.approve_candidate_id)
            result["execution"]=adapter.last_report
        print(canonical_json(result).decode());return 0
    except SDKError as e:print(canonical_json({"status":"blocked","reason":str(e),"execution":adapter.last_report if adapter else None}).decode())
    except Exception:print(canonical_json({"status":"blocked","reason":"mp_sdk.failed_closed","execution":adapter.last_report if adapter else None}).decode())
    return 1
if __name__=="__main__":raise SystemExit(main())
