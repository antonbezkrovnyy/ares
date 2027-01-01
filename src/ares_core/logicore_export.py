"""Local exact XP normalization candidate -> Logicore/Saturn YAML handoff.

No vendored converter, model, network, direct product install, latest pointer,
or VRL rewriting. Conversion is distinct from target runtime replay.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import Protocol

from .bundle_registry import BundleError,_require
from .contracts import canonical_json,content_digest,digest_bytes,load_json
from .mp_xp_export import FORMAT as XP_FORMAT,MAPPING_FORMAT,PRODUCT_VERSION,TARGET_TYPES,_target_value,MANDATORY
from .rules_export import _publish

FORMAT="ares.logicore.normalization/1.0.0"
CONVERSION_CONFIG="ares.logicore.converter-config/1.0.0"
REPLAY_FORMAT="ares.logicore.runtime-receipt/1.0.0"
_HEX=re.compile(r"[a-f0-9]{64}\Z")
_VERSION=re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_NAME=re.compile(r"[a-z][a-z0-9_.-]{0,95}\Z")
# Input and output file representation fences; explicit operator run limits
# below can further constrain subprocess. Not product performance defaults.
MAX_PACKAGE_BYTES=8*1024*1024
MAX_OUTPUT_BYTES=32*1024*1024


def _digest(x):return type(x) is str and _HEX.fullmatch(x) is not None


def _snapshot(x):
    try:return load_json(canonical_json(x).decode("utf-8"))
    except Exception:raise BundleError("logicore.schema") from None


def _private_json(path,expected_sha):
    _require(_digest(expected_sha),"logicore.authorization")
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            info=os.fstat(f.fileno())
            _require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and 0<info.st_size<=MAX_PACKAGE_BYTES
                      and (os.name!="posix" or (info.st_uid==os.getuid() and not info.st_mode&0o077)),
                     "logicore.private_file")
            raw=f.read(MAX_PACKAGE_BYTES+1)
        _require(len(raw)==info.st_size and digest_bytes(raw)==expected_sha,"logicore.authorization")
        return load_json(raw.decode("utf-8","strict"))
    except BundleError:raise
    except Exception:raise BundleError("logicore.private_file") from None


def _candidate(value,approved_id):
    try:
        c=_snapshot(value)
        _require(type(c) is dict and set(c)=={"manifest","formula","mapping","sdk_replay_cases","capability_matrix","local_validation"},
                 "logicore.xp_candidate")
        m=c["manifest"];formula=c["formula"];mapping=c["mapping"];cases=c["sdk_replay_cases"]
        _require(type(m) is dict and m["format"]==XP_FORMAT and m["status"]=="candidate_unverified"
            and m["target_vendor"]=="mp_siem" and m["product_version"]==PRODUCT_VERSION
            and m["data_class"]=="owner_attested_synthetic_only"
            and m["sdk_verified"] is False and m["product_imported"] is False and m["community_delivery"] is False
            and _digest(approved_id) and m["candidate_id"]==approved_id
            and content_digest({k:v for k,v in m.items() if k!="candidate_id"})==approved_id
            and type(formula) is str and formula.startswith("TEXT = '{$ares_raw=REST}'\nCOND = ")
            and m["formula_sha256"]==digest_bytes(formula.encode("utf-8"))
            and m["mapping_digest"]==content_digest(mapping)
            and m["sdk_replay_cases_digest"]==content_digest(cases)
            and m["capability_matrix_digest"]==content_digest(c["capability_matrix"])
            and c["local_validation"]["passed"] is True and c["local_validation"]["admitted_full_chain_gate_passed"] is True,
            "logicore.xp_candidate")
        parser=mapping["parser"];name=parser["id"]
        _require(mapping["format"]==MAPPING_FORMAT and mapping["product_version"]==PRODUCT_VERSION
            and mapping["source_id"]==m["source_id"] and type(name) is str and _NAME.fullmatch(name)
            and name!="appendix.xp" and _digest(parser["digest"]),"logicore.xp_candidate")
        targets=[r["target"] for r in mapping["fields"]]
        _require(targets==sorted(set(targets)) and MANDATORY<=set(targets)<=set(TARGET_TYPES),"logicore.xp_candidate")
        _require(type(cases) is list and 0<len(cases)<=256,"logicore.xp_controls")
        seen=set();positive=negative=False
        for row in cases:
            _require(type(row) is dict and set(row)=={"id","raw_sha256","raw","stage_category","expected"}
                and type(row["id"]) is str and row["id"] not in seen and type(row["raw"]) is str
                and row["raw_sha256"]==digest_bytes(row["raw"].encode("utf-8"))
                and row["stage_category"] in ("positive","negative","boundary"),"logicore.xp_controls")
            seen.add(row["id"])
            x=row["expected"]
            _require(x is None or (type(x) is dict and MANDATORY<=set(x)<=set(targets)
                         and all(_target_value(k,v) for k,v in x.items())),"logicore.xp_controls")
            positive|=x is not None;negative|=x is None
        _require(positive and negative,"logicore.xp_controls")
        return c,name,targets
    except BundleError:raise
    except Exception:raise BundleError("logicore.xp_candidate") from None


def prepare_conversion(candidate,*,approved_candidate_id):
    c,name,targets=_candidate(candidate,approved_candidate_id);m=c["manifest"]
    # Exact old public Normalization CLI interface, one artifact only. No
    # newest lookup, taxonomy service, partial set or appendix invention.
    inp={"rules":[{"id":approved_candidate_id,"name":name,"formula":c["formula"]}]}
    manifest={"format":FORMAT,"status":"awaiting_converter","xp_candidate_id":approved_candidate_id,
        "xp_formula_sha256":m["formula_sha256"],"native_bundle_id":m["bundle_id"],"native_rules_digest":m["rules_digest"],
        "native_examples_digest":m["examples_digest"],"projection_fields":targets,"parser_id":name,
        "converter_input_digest":content_digest(inp),"replay_cases_digest":content_digest(c["sdk_replay_cases"]),
        "data_class":"owner_attested_synthetic_only","mp_sdk_verified":False,"logicore_runtime_verified":False,
        "product_imported":False,"community_delivery":False}
    manifest["handoff_id"]=content_digest(manifest)
    return {"manifest":manifest,"converter_input":inp,"replay_cases":c["sdk_replay_cases"]}


def _prepare(value):
    p=_snapshot(value);m=p["manifest"];inp=p["converter_input"];cases=p["replay_cases"]
    _require(type(p) is dict and set(p)=={"manifest","converter_input","replay_cases"}
        and m["format"]==FORMAT and m["status"]=="awaiting_converter"
        and m["handoff_id"]==content_digest({k:v for k,v in m.items() if k!="handoff_id"})
        and m["converter_input_digest"]==content_digest(inp) and m["replay_cases_digest"]==content_digest(cases)
        and type(inp) is dict and set(inp)=={"rules"} and type(inp["rules"]) is list and len(inp["rules"])==1,
        "logicore.handoff")
    r=inp["rules"][0]
    _require(set(r)=={"id","name","formula"} and r["id"]==m["xp_candidate_id"] and r["name"]==m["parser_id"]
        and m["xp_formula_sha256"]==digest_bytes(r["formula"].encode("utf-8")),"logicore.handoff")
    return p


def _private_dir(path):
    path=Path(path)
    try:
        path.mkdir(mode=0o700,parents=True,exist_ok=True);i=path.lstat()
        _require(stat.S_ISDIR(i.st_mode) and (os.name!="posix" or
            (i.st_uid==os.getuid() and not i.st_mode&0o077)),"logicore.destination")
        return path
    except OSError:raise BundleError("logicore.destination") from None


def write_prepared(prepared,directory):
    p=_prepare(prepared);directory=_private_dir(directory);m=p["manifest"]
    stem=m["handoff_id"]
    a=_publish(directory,stem+".logicore-input.json",canonical_json(p["converter_input"])+b"\n")
    b=_publish(directory,stem+".logicore-handoff.json",canonical_json(p)+b"\n")
    return {"status":"awaiting_converter","handoff_id":stem,"input_path":str(a),"handoff_path":str(b),
            "logicore_runtime_verified":False,"product_imported":False}


def _file_sha(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno());_require(stat.S_ISREG(before.st_mode),"logicore.converter_installation")
        import hashlib
        h=hashlib.sha256()
        while block:=f.read(1024*1024):h.update(block)
        after=os.fstat(f.fileno());_require((before.st_size,before.st_mtime_ns,before.st_ino)==
            (after.st_size,after.st_mtime_ns,after.st_ino),"logicore.converter_installation")
    return h.hexdigest()


def _config(config):
    x=_snapshot(config)
    keys={"format","kind","version","source_revision","executable","installation_root","installation_files",
          "executable_sha256","timeout_seconds","max_output_bytes"}
    _require(type(x) is dict and set(x)==keys and x["format"]==CONVERSION_CONFIG
        and x["kind"] in ("owner_attested_converter","protocol_fixture")
        and type(x["version"]) is str and _VERSION.fullmatch(x["version"])
        and type(x["source_revision"]) is str and re.fullmatch(r"[A-Za-z0-9._+-]{1,128}",x["source_revision"])
        and _digest(x["executable_sha256"]) and type(x["timeout_seconds"]) is int and x["timeout_seconds"]>0
        and type(x["max_output_bytes"]) is int and 0<x["max_output_bytes"]<=MAX_OUTPUT_BYTES,
        "logicore.converter_config")
    root=Path(x["installation_root"]);exe=Path(x["executable"]);rows=x["installation_files"]
    _require(root.is_absolute() and exe.is_absolute() and root.resolve()==root and exe.resolve()==exe
        and exe.is_relative_to(root) and type(rows) is list and bool(rows),"logicore.converter_config")
    paths=[]
    for row in rows:
        _require(type(row) is dict and set(row)=={"path","sha256"} and type(row["path"]) is str
            and _digest(row["sha256"]),"logicore.converter_config")
        rel=Path(row["path"]);path=root/rel
        _require(not rel.is_absolute() and row["path"]==rel.as_posix() and ".." not in rel.parts
            and path.resolve()==path and path.is_relative_to(root),"logicore.converter_config")
        paths.append(row["path"])
    _require(paths==sorted(set(paths)) and exe.relative_to(root).as_posix() in paths,"logicore.converter_config")
    return x,root,exe


def _installation(config):
    x,root,exe=_config(config)
    try:
        for row in x["installation_files"]:
            _require(_file_sha(root/row["path"])==row["sha256"],"logicore.converter_installation")
        _require(_file_sha(exe)==x["executable_sha256"] and os.access(exe,os.X_OK),"logicore.converter_installation")
    except BundleError:raise
    except (OSError,ValueError):raise BundleError("logicore.converter_installation") from None
    # Version/source revision and completeness of the installation manifest
    # are owner attestations; old converter CLI has no --version. Actual files
    # on the supplied list are independently verified before and after.
    return x,root,exe


def _output(path,limit):
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            i=os.fstat(f.fileno())
            _require(stat.S_ISREG(i.st_mode) and i.st_nlink==1 and 0<i.st_size<=limit,"logicore.converter_output")
            body=f.read(limit+1)
        _require(len(body)==i.st_size,"logicore.converter_output")
        return body
    except BundleError:raise
    except OSError:raise BundleError("logicore.converter_output") from None


class LocalConverterCLI:
    """Explicit trusted local executable, no shell/ambient credentials.

    On Linux/POSIX an internal wrapper applies RLIMIT_FSIZE to each regular
    output file and then execs the approved converter. Owner remains responsible
    for isolating actual installation (including network if needed) and complete
    dependency manifest. No hidden download, fallback or retry.
    """
    def convert(self, *,config,converter_input):
        x,root,exe=_installation(config)
        _require(os.name=="posix","logicore.converter_platform")
        with TemporaryDirectory(prefix="ares-logicore-") as tmp:
            d=Path(tmp);inp=d/"input.json";out=d/"normalization.yml";report=d/"results.json"
            inp.write_bytes(canonical_json(converter_input)+b"\n");inp.chmod(0o600)
            argv=[str(exe),"dump","--type","normalization","--input",str(inp),"--output",str(out),"--results",str(report)]
            # This fixed wrapper, not a user string, permits safe file limits
            # without preexec_fn in a potentially multithreaded Python host.
            wrapper=("import os,resource,sys; n=int(sys.argv[1]); "
                     "resource.setrlimit(resource.RLIMIT_FSIZE,(n,n)); os.execv(sys.argv[2],sys.argv[2:])")
            env={"PATH":str(exe.parent)+":/usr/bin:/bin","HOME":tmp,"LANG":"C.UTF-8","PYTHONNOUSERSITE":"1"}
            try:
                proc=subprocess.Popen([sys.executable,"-I","-c",wrapper,str(x["max_output_bytes"]),*argv],
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                    cwd=d,env=env,start_new_session=True)
                try:code=proc.wait(timeout=x["timeout_seconds"])
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid,signal.SIGKILL);proc.wait()
                    raise BundleError("logicore.converter_timeout") from None
            except BundleError:raise
            except OSError:raise BundleError("logicore.converter_failed") from None
            _require(code==0,"logicore.converter_failed")
            _installation(x)
            yml=_output(out,x["max_output_bytes"]);rep=_output(report,x["max_output_bytes"])
            return yml,rep


def _yaml_module():
    try:import yaml;return yaml
    except ImportError:raise BundleError("logicore.yaml_validator_missing") from None


def _yaml_rule(raw,name,identity):
    yaml=_yaml_module()
    try:
        text=raw.decode("utf-8","strict")
        # No custom tags, anchors/aliases or duplicate mappings. Never execute
        # VRL or load arbitrary YAML objects. Parse only the structure returned
        # by the exact converter, and preserve the original bytes.
        for tok in yaml.scan(text,Loader=yaml.SafeLoader):
            _require(not isinstance(tok,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken,yaml.tokens.TagToken)),
                     "logicore.yaml_shape")
        class Strict(yaml.SafeLoader):pass
        def mapping(loader,node,deep=False):
            out={}
            for k,v in node.value:
                key=loader.construct_object(k,deep=deep)
                _require(type(key) is str and key not in out,"logicore.yaml_shape")
                out[key]=loader.construct_object(v,deep=deep)
            return out
        Strict.add_constructor("tag:yaml.org,2002:map",mapping)
        doc=yaml.load(text,Loader=Strict)
        _require(type(doc) is dict and set(doc)=={"appendix","rules"} and doc["appendix"] is None
            and type(doc["rules"]) is list and len(doc["rules"])==1,"logicore.yaml_shape")
        rule=doc["rules"][0]
        _require(type(rule) is dict and set(rule)=={"name","uuid","subformulas","rule_info"}
            and rule["name"]==name and rule["uuid"]==identity and rule["subformulas"] in (None,[]),"logicore.yaml_identity")
        info=rule["rule_info"];grok=info["grok"]
        _require(type(info) is dict and set(info)=={"grok","condition","body"}
            and type(grok) is dict and set(grok)=={"kind","pattern"} and grok["kind"]=="TEXT"
            and grok["pattern"]=="{$ares_raw=REST}"
            and type(info["condition"]) is str and bool(info["condition"].strip())
            and type(info["body"]) is str and bool(info["body"].strip()),"logicore.yaml_shape")
        return sorted(set(re.findall(r"\bmp_[a-zA-Z0-9_]+\b",info["condition"]+"\n"+info["body"])))
    except BundleError:raise
    except Exception:raise BundleError("logicore.yaml_shape") from None


def convert_prepared(prepared,config,adapter,*,approved_handoff_id,approved_config_digest):
    # No actual adapter call on bad identity/authority or missing validator.
    p=_prepare(prepared);m=p["manifest"];x,_,_=_config(config)
    _require(m["handoff_id"]==approved_handoff_id and content_digest(x)==approved_config_digest,
             "logicore.authorization")
    _yaml_module()
    _require(type(adapter) is LocalConverterCLI,"logicore.converter_adapter")
    yaml_bytes,report_bytes=adapter.convert(config=x,converter_input=_snapshot(p["converter_input"]))
    _require(type(yaml_bytes) is bytes and type(report_bytes) is bytes
        and 0<len(yaml_bytes)<=x["max_output_bytes"] and 0<len(report_bytes)<=x["max_output_bytes"],"logicore.converter_output")
    try:
        report=load_json(report_bytes.decode("utf-8","strict"))
        _require(type(report) is dict and set(report)=={"results"} and type(report["results"]) is list
                 and len(report["results"])==1,"logicore.converter_report")
        row=report["results"][0]
        _require(type(row) is dict and set(row)=={"id","name","status","error_message"}
            and row["id"]==m["xp_candidate_id"] and row["name"]==m["parser_id"],"logicore.converter_report")
        # Old CLI returns success exit code even per-rule failure. Never export
        # partial/empty YAML, nor echo diagnostics that may contain path/body.
        _require(row["status"]=="success" and row["error_message"] is None,"logicore.converter_rule_failed")
    except BundleError:raise
    except Exception:raise BundleError("logicore.converter_report") from None
    helpers=_yaml_rule(yaml_bytes,m["parser_id"],m["xp_candidate_id"])
    result={"format":FORMAT,"handoff_id":m["handoff_id"],"xp_candidate_id":m["xp_candidate_id"],
        "xp_formula_sha256":m["xp_formula_sha256"],"parser_id":m["parser_id"],"native_bundle_id":m["native_bundle_id"],
        "native_rules_digest":m["native_rules_digest"],"native_examples_digest":m["native_examples_digest"],
        "converter_input_digest":m["converter_input_digest"],"converter_config_digest":approved_config_digest,
        "converter_version_owner_attested":x["version"],"converter_source_revision_owner_attested":x["source_revision"],
        "converter_installation_files_digest":content_digest(x["installation_files"]),
        "converter_kind":x["kind"],"converter_report_sha256":digest_bytes(report_bytes),
        "yaml_sha256":digest_bytes(yaml_bytes),"replay_cases_digest":m["replay_cases_digest"],
        "projection_fields":m["projection_fields"],"potential_helper_identifiers":helpers,
        "data_class":"owner_attested_synthetic_only","mp_sdk_verified":False,"logicore_runtime_verified":False,
        "product_imported":False,"community_delivery":False,
        "status":"converter_produced_yaml_unverified" if x["kind"]=="owner_attested_converter" else "protocol_fixture_not_converter_proof"}
    result["logicore_candidate_id"]=content_digest(result)
    return {"manifest":result,"yaml":yaml_bytes.decode("utf-8","strict"),"replay_cases":p["replay_cases"]}


def write_converted(value,directory):
    m=value["manifest"];text=value["yaml"];directory=_private_dir(directory)
    _require(m["logicore_candidate_id"]==content_digest({k:v for k,v in m.items() if k!="logicore_candidate_id"})
        and m["yaml_sha256"]==digest_bytes(text.encode("utf-8"))
        and m["replay_cases_digest"]==content_digest(value["replay_cases"]),"logicore.converted")
    _require((m["converter_kind"],m["status"]) in (("owner_attested_converter","converter_produced_yaml_unverified"),
        ("protocol_fixture","protocol_fixture_not_converter_proof")),"logicore.converted")
    _yaml_rule(text.encode("utf-8"),m["parser_id"],m["xp_candidate_id"])
    stem=m["logicore_candidate_id"]
    # Fixture output never has a deployable normalization.yml suffix.
    suffix=".normalization.yml" if m["status"]=="converter_produced_yaml_unverified" else ".fixture-only.yml"
    a=_publish(directory,stem+suffix,text.encode("utf-8"));b=_publish(directory,stem+".logicore-candidate.json",canonical_json(value)+b"\n")
    return {"status":m["status"],"logicore_candidate_id":stem,"yaml_path":str(a),"manifest_path":str(b),
            "logicore_runtime_verified":False,"product_imported":False}


class LogicoreRuntimeAdapter(Protocol):
    """Trusted local installed Logicore/Saturn replay adapter, not bundled.

    Must test exactly the provided YAML and each raw body, no expected answers,
    no alternate rule/helper substitution or product import. Return exact
    one-per-input receipt including actual typed field projection and count.
    """
    def replay(self,*,runtime_binding:dict,yaml_text:str,inputs:list,projection_fields:list[str])->dict: ...


def verify_runtime(candidate,binding,adapter,*,approved_candidate_id,approved_binding_digest):
    c=_snapshot(candidate);m=c["manifest"];b=_snapshot(binding)
    _require(type(b) is dict and set(b)=={"runtime_version","runtime_sha256","helpers_digest","configuration_digest"}
        and type(b["runtime_version"]) is str and _VERSION.fullmatch(b["runtime_version"])
        and all(_digest(b[k]) for k in ("runtime_sha256","helpers_digest","configuration_digest"))
        and content_digest(b)==approved_binding_digest,"logicore.runtime_authorization")
    _require(m["status"]=="converter_produced_yaml_unverified" and m["converter_kind"]=="owner_attested_converter"
        and m["logicore_candidate_id"]==approved_candidate_id
        and approved_candidate_id==content_digest({k:v for k,v in m.items() if k!="logicore_candidate_id"})
        and m["yaml_sha256"]==digest_bytes(c["yaml"].encode("utf-8"))
        and m["replay_cases_digest"]==content_digest(c["replay_cases"]),"logicore.runtime_candidate")
    inputs=[]
    for row in c["replay_cases"]:
        _require(row["raw_sha256"]==digest_bytes(row["raw"].encode("utf-8")),"logicore.runtime_candidate")
        inputs.append({k:row[k] for k in ("id","raw_sha256","raw")})
    receipt=_snapshot(adapter.replay(runtime_binding=b,yaml_text=c["yaml"],inputs=inputs,
                                     projection_fields=m["projection_fields"]))
    _require(type(receipt) is dict and set(receipt)=={"format","runtime_binding_digest","yaml_sha256","loaded","cases"}
        and receipt["format"]==REPLAY_FORMAT and receipt["runtime_binding_digest"]==approved_binding_digest
        and receipt["yaml_sha256"]==m["yaml_sha256"] and receipt["loaded"] is True
        and type(receipt["cases"]) is list and len(receipt["cases"])==len(c["replay_cases"]),"logicore.runtime_receipt")
    for row,expected in zip(receipt["cases"],c["replay_cases"]):
        _require(type(row) is dict and set(row)=={"id","raw_sha256","event_count","actual"}
            and row["id"]==expected["id"] and row["raw_sha256"]==expected["raw_sha256"]
            and type(row["event_count"]) is int and row["event_count"]==int(expected["expected"] is not None)
            and canonical_json(row["actual"])==canonical_json(expected["expected"]),"logicore.runtime_replay_mismatch")
    return {"status":"logicore_runtime_replay_verified_by_trusted_adapter","logicore_candidate_id":approved_candidate_id,
        "receipt_digest":content_digest(receipt),"runtime_binding_digest":approved_binding_digest,
        "logicore_runtime_verified":True,"product_imported":False,"community_delivery":False,
        "case_count":len(c["replay_cases"])}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--xp-candidate",required=True,type=Path);p.add_argument("--xp-candidate-file-sha256",required=True)
    p.add_argument("--xp-candidate-id",required=True);p.add_argument("--approve-synthetic-export",action="store_true",required=True)
    p.add_argument("--output-dir",required=True,type=Path)
    p.add_argument("--converter-config",type=Path);p.add_argument("--converter-config-file-sha256")
    p.add_argument("--approve-converter-execution",action="store_true")
    a=p.parse_args(argv)
    try:
        c=_private_json(a.xp_candidate,a.xp_candidate_file_sha256)
        prepared=prepare_conversion(c,approved_candidate_id=a.xp_candidate_id)
        if a.converter_config is None:
            _require(a.converter_config_file_sha256 is None and not a.approve_converter_execution,"logicore.authorization")
            result=write_prepared(prepared,a.output_dir)
        else:
            _require(a.approve_converter_execution is True,"logicore.authorization")
            config=_private_json(a.converter_config,a.converter_config_file_sha256)
            _require(config.get("kind")=="owner_attested_converter","logicore.converter_config")
            converted=convert_prepared(prepared,config,LocalConverterCLI(),
                approved_handoff_id=prepared["manifest"]["handoff_id"],approved_config_digest=content_digest(config))
            result=write_converted(converted,a.output_dir)
        print(canonical_json(result).decode("utf-8"));return 0
    except BundleError as e:
        print(json.dumps({"status":"blocked","reason":str(e)}));return 1
    except Exception:
        print(json.dumps({"status":"blocked","reason":"logicore.failed_closed"}));return 1


if __name__=="__main__":
    raise SystemExit(main())
