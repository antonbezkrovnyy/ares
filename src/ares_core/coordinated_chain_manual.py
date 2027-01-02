"""Manual owner-only entrypoint for ONE K20 gamma 18-role synthetic chain.

Not the six-case K20 matrix, a production workflow, or arbitrary data/source
import. Prepare/upload never read the provider key or make a model request.
Execution requires a separate exact manifest approval and an owner-attested
exclusive provider-account window; the in-process rate gate is NOT an
account-wide distributed limiter. No provider retry or resumption.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
from pathlib import Path
from urllib.parse import urlsplit

from .contracts import canonical_json,content_digest,load_json,validate_contract
from .coordinated_chain_admission import (ChainExperiment,ChainManualAdmission,CoordinatedChainRoute,
    ROLE_ORDER,REQUIRED_FORMATS,PROFILE,RoleBudget,digest)
from .coordinated_chain_live import prepare_http_manifest,run_http_chain
from .coordinated_chain_trace import prepare_upload,_directory
from .experiment_admission import CONFIRMED_CHAT_PLAN,ProviderPlan
from .f07_pilot import runtime_binary
from .research_gateway import ResearchProviderConfig
from .research_trace import validate_recipient,_read_file
from .study_live import SuiteRateGate,KEY_ENV,_GH

SCOPE="one_k20_gamma_18_role_chain_not_six_case_matrix"
MAX_INT=(1<<53)-1
GH_JOB_SECONDS=360*60

class ManualStop(ValueError):
    """Fixed safe reasons only; never provider output, URL, model or key."""

def _need(ok,reason):
    if not ok:raise ManualStop("chain.manual."+reason)

def _shape(value,keys):_need(type(value)is dict and set(value)==set(keys),"budget_shape")

def _positive(n):return type(n)is int and 1<=n<=MAX_INT

def _money(amount):
    _need(type(amount)is str and len(amount)<=32,"money")
    m=validate_contract("Money",{"currency":"RUB","amount":amount})
    _need(m=={"currency":"RUB","amount":"0"},"included_plan_zero_cost");return m


def parse_budget(raw):
    """Closed operator budget. No computed allowance from prior scripted runs."""
    _need(type(raw)is str and len(raw.encode("utf-8"))<=32768,"budget_size")
    obj=load_json(raw);_shape(obj,("case","per_call","finish_corrections","provider_plan","roles"))
    case,per=obj["case"],obj["per_call"]
    _shape(case,("max_calls","input_total","output_total","max_cost","timeout_seconds"))
    _shape(per,("max_input_tokens","max_output_tokens","max_cost","io_seconds"))
    _need(all(_positive(case[k])for k in ("max_calls","input_total","output_total","timeout_seconds")) and
          all(_positive(per[k])for k in ("max_input_tokens","max_output_tokens","io_seconds")) and
          len(ROLE_ORDER)<=case["max_calls"] and case["timeout_seconds"]<=GH_JOB_SECONDS,"case_budget")
    total,per_money=_money(case["max_cost"]),_money(per["max_cost"])
    _shape(obj["provider_plan"],("max_concurrent","requests_per_minute","context_tokens","max_completion_tokens"))
    plan=ProviderPlan(**obj["provider_plan"]);_need(plan==CONFIRMED_CHAT_PLAN,"provider_plan")
    rs=obj["roles"];_need(type(rs)is list and len(rs)==len(ROLE_ORDER),"roles")
    roles=[]
    for r,name in zip(rs,ROLE_ORDER):
        _shape(r,("role","model_calls","tool_calls","max_input_tokens","max_output_tokens","max_cost"))
        _need(r["role"]==name,"role_order")
        roles.append(RoleBudget(**{**r,"max_cost":_money(r["max_cost"])}))
    a=ChainExperiment(plan,case["max_calls"],per["max_input_tokens"],per["max_output_tokens"],
                      case["timeout_seconds"],per["io_seconds"],obj["finish_corrections"],tuple(roles))
    return a,case["input_total"],case["output_total"],total,per_money


def _key_public(path,fingerprint):
    _need(path is not None and digest(fingerprint),"trace_recipient")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb")as f:
        st=os.fstat(f.fileno());_need(stat.S_ISREG(st.st_mode)and 0<st.st_size<=4096,"trace_recipient");pem=f.read(4097)
    validate_recipient(pem,fingerprint);return pem


def _route(args,credential):
    # The manual GitHub workflow authenticates the owner and selects exact main
    # source. These environment values are a composition guard, not a new auth
    # service; don't expose this as a remote endpoint or accept task arguments.
    _need(args.github_confirmed_chat_plan and all(os.getenv(k)==v for k,v in _GH.items()),"owner_workflow")
    base,model=os.getenv("ARES_APPROVED_CHAT_BASE_URL"),os.getenv("ARES_APPROVED_CHAT_MODEL")
    _need(type(base)is str and bool(base)and type(model)is str and bool(model),"approved_route_missing")
    u=urlsplit(base);_need(u.scheme=="https"and bool(u.hostname)and u.hostname not in {"127.0.0.1","::1","localhost"} and
          not(u.username or u.password or u.query or u.fragment)and not any(x.isspace()for x in base),"approved_route")
    endpoint=base.rstrip("/")+"/chat/completions"
    a,inputs,outputs,total,per=parse_budget(args.budget_json)
    cfg=ResearchProviderConfig(endpoint,model,KEY_ENV,"customer_provider","customer","RUB","0","0",a.io_timeout_seconds,False,tuple(sorted(REQUIRED_FORMATS)))
    pem=_key_public(args.trace_public_key,args.trace_key_sha256)
    gate=SuiteRateGate(a.plan.requests_per_minute,a.case_timeout_seconds,a.calls)
    return CoordinatedChainRoute(cfg,a,endpoint,total,per,inputs,outputs,True,True,True,pem,args.trace_key_sha256,credential,gate)


def _manifest(args,credential):
    _need(args.runtime is not None,"runtime_required")
    b=runtime_binary(args.runtime);_need(b is not None and b.is_file()and os.access(b,os.X_OK),"runtime_required")
    r=_route(args,credential);m=prepare_http_manifest(r,b)
    _need(m["profile"]==PROFILE and len(m["admission"]["roles"])==len(ROLE_ORDER),"profile")
    return b,r,m


def _private_manifest(path,manifest):
    # Optional owner-visible local preregistration file, never an upload.
    d=path.parent.lstat();_need(stat.S_ISDIR(d.st_mode)and d.st_uid==os.getuid()and not d.st_mode&0o077,"manifest_parent")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb")as f:f.write(canonical_json(manifest));f.flush();os.fsync(f.fileno())


def _approved(args,r,m):
    _need(digest(args.approve_manifest_digest)and content_digest(m)==args.approve_manifest_digest,"manifest_approval")
    return ChainManualAdmission(r,m["runtime_sha256"],m["source_tree_digest"],args.approve_manifest_digest,True,True)


def _public_preparation(m):
    return {"status":"manifest_prepared_no_network","scope":SCOPE,"profile":PROFILE,
            "manifest_digest":content_digest(m),"owner_corpus_digest":m["owner_corpus_digest"],
            "runtime_sha256":m["runtime_sha256"],"source_tree_digest":m["source_tree_digest"],
            "route_digest":content_digest(m["admission"]["route"]),"recipient_sha256":m["admission"]["route"]["recipient_sha256"],
            "planned_roles":list(ROLE_ORDER),"experiment":m["admission"]["experiment"],"http_handoffs":0}


def _public_result(report):
    # Do NOT expose report.json wholesale; this projection is counts, proof
    # digests, hashes and explicit scope only. The upload path verifies shards.
    _need(type(report)is dict and report.get("status")=="complete"and report.get("profile")==PROFILE and
          report.get("external_provider_completed_verified_case")is True and report.get("all_call_rows_settled")is True,"chain_not_verified")
    u=report["usage"];_need(u["accounting_complete"]is True and u["unsettled_rows"]==u["released_rows"]==0 and
          u["settled_rows"]==u["ledger_rows"]==report["possible_http_handoffs"] and
          tuple(t["role"]for t in report["tasks"])==ROLE_ORDER,"chain_not_verified")
    return {"status":"complete","scope":SCOPE,"profile":PROFILE,"external_provider_completed_verified_case":True,
            "owner_roles_verified":len(ROLE_ORDER),"all_call_rows_settled":True,
            "possible_http_handoffs":report["possible_http_handoffs"],"usage":{k:u[k]for k in
            ("accounting_complete","ledger_rows","settled_rows","unsettled_rows","actual_input_tokens","actual_output_tokens","currency","confirmed_cost")},
            "manifest_digest":report["manifest_digest"],"trace_index_digest":report["trace_index_digest"],
            "final_owner_proof_digest":report["final_owner_proof_digest"],"live_autonomous_proof":False,
            "whole_six_case_matrix_verified":False}


class _Cli(argparse.ArgumentParser):
    def error(self,message):self.exit(2,"Invalid K20 chain arguments. Use --help; no credentials on the command line.\n")


def main(argv=None):
    p=_Cli(description=__doc__,allow_abbrev=False);mode=p.add_mutually_exclusive_group()
    mode.add_argument("--prepare-manifest",action="store_true");mode.add_argument("--execute",action="store_true");mode.add_argument("--prepare-upload",type=Path)
    p.add_argument("--runtime",type=Path);p.add_argument("--budget-json");p.add_argument("--trace-public-key",type=Path);p.add_argument("--trace-key-sha256")
    p.add_argument("--github-confirmed-chat-plan",action="store_true");p.add_argument("--manifest-output",type=Path)
    p.add_argument("--approve-manifest-digest");p.add_argument("--state-dir",type=Path);p.add_argument("--destination",type=Path)
    p.add_argument("--confirm-exclusive-provider-window",action="store_true");p.add_argument("--confirm-synthetic-activation",action="store_true")
    p.add_argument("--confirm-external-synthetic",action="store_true");args=p.parse_args(argv);secret=[None];started=False
    def emit(value):print(json.dumps(value,sort_keys=True,separators=(",",":")))
    if not(args.prepare_manifest or args.execute or args.prepare_upload is not None):emit({"status":"no_network","http_handoffs":0,"scope":SCOPE});return 0
    try:
        if args.prepare_manifest:
            _need(args.state_dir is None and args.approve_manifest_digest is None and args.destination is None,"prepare_args")
            b,r,m=_manifest(args,lambda:secret[0])
            if args.manifest_output is not None:_private_manifest(args.manifest_output,m)
            emit(_public_preparation(m));return 0
        _need(args.manifest_output is None,"mode_args")
        if args.prepare_upload is not None:
            _need(args.state_dir is None and args.destination is not None,"upload_args")
            b,r,m=_manifest(args,lambda:secret[0]);a=_approved(args,r,m)
            _directory(args.prepare_upload)
            _need(_read_file(args.prepare_upload/"owner-manifest.json",8*1024*1024)==m,"upload_manifest")
            index=prepare_upload(args.prepare_upload,args.destination,a)
            emit({"status":"prepared_upload","scope":SCOPE,"trace_index_status":index["status"],"trace_index_digest":content_digest(index),"accounting_complete":index["usage"]["accounting_complete"],"http_handoffs":0});return 0
        _need(args.execute and args.state_dir is not None and args.destination is None and not args.state_dir.exists()and not args.state_dir.is_symlink() and
             args.confirm_exclusive_provider_window and args.confirm_synthetic_activation and args.confirm_external_synthetic,"execution_authorization")
        b,r,m=_manifest(args,lambda:secret[0]);a=_approved(args,r,m)
        # No key read before all budgets, source/runtime/recipient/route, exact
        # preregistration digest and separate execution grants have verified.
        secret[0]=os.environ.pop(KEY_ENV,None);_need(type(secret[0])is str and 0<len(secret[0])<=4096 and all(33<=ord(c)<=126 for c in secret[0]),"credential")
        systemroot=os.environ.get("SYSTEMROOT")if os.name=="nt"else None
        os.environ.clear();os.environ.update(PATH=os.defpath,LANG="C.UTF-8",LC_ALL="C.UTF-8")
        if systemroot:os.environ["SYSTEMROOT"]=systemroot
        started=True;report=run_http_chain(b,args.state_dir,a,external_execution_authorized=True)
        emit(_public_result(report));return 0
    except ManualStop as exc:
        emit({"status":"stopped","scope":SCOPE,"reason":str(exc),"reconciliation_required":started,"http_handoffs":None if started else 0,"automatic_retry":False});return 1
    except Exception:
        emit({"status":"stopped","scope":SCOPE,"reason":"chain.manual.closed_or_unverified","reconciliation_required":started,"http_handoffs":None if started else 0,"automatic_retry":False});return 1
    finally:secret[0]=None

if __name__=="__main__":raise SystemExit(main())
