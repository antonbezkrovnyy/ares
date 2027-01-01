"""Candidate-free private owner drafts for the exact built-in stand fixture.

Preparation only: no new task, owner approval, model call, registry release,
policy provisioning, activation or replay. Never generalizes arbitrary input
into a synthetic classification. The unstructured fixture remains unknown.
"""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
from uuid import UUID, uuid4

from .contracts import canonical_json, load_json, validate_id
from .domains.examples import SOURCE, baseline_examples, baseline_rules, demo_examples, demo_record
from .domains.pipeline import parse, normalize
from .domains.rules import ref
from .downstream_examples import document_catalog
from .fixture_ingress import read_fixture_manifest
from .parser_owner_plan import load_owner_plan
from .runtime_stand import RuntimeStand, _private_dir, _owned_file
from .stand_coordination import StandCoordinationHost
from .stand_k18_plans import FORMAT as DOWNSTREAM_FORMAT
from .stand_research import StandResearch, _read_private, _document
from .stand_sample import _sample_bytes, _read, _SAMPLE, _MANIFEST, _INPUT

TARGETS={"parser":"stand.sample.document.parser","normalization":"stand.sample.document.normalization",
         "taxonomy":"stand.sample.document.taxonomy"}
FIELDS=("timestamp","user","op","object","bytes")


class SampleResearchError(ValueError):pass


def _need(ok,code):
    if not ok:raise SampleResearchError("sample_research."+code)


def _sha(body):return sha256(body).hexdigest()


def _fixture(stand,observation_id):
    _need(stand.source==SOURCE,"source")
    validate_id(observation_id);d=_private_dir(stand.root/_SAMPLE)
    data=_sample_bytes();plan=load_json(_read(d/_MANIFEST,8192))
    _need(type(plan) is dict and plan=={"format":"ares.stand.synthetic-sample-plan/1","scope":stand.scope,"source":SOURCE,
        "classification":"synthetic_fixture","upload_id":plan.get("upload_id"),"sha256":_sha(data),
        "max_file_bytes":len(data),"max_rows":3,"rows":3,"approval_required":True} and
        _read(d/_INPUT,len(data))==data,"sample_manifest")
    o=stand.flow.ingress_origin(stand.scope,observation_id)
    raw=data.splitlines()[1].decode("utf-8")
    _need(o["source"]==SOURCE and o["upload_id"]==plan["upload_id"] and o["position"]==1 and
          o["input_digest"]==_sha(raw.encode()),"sample_document_observation_required")
    m=read_fixture_manifest(stand.root/"fixture-uploads.db",scope=stand.scope,source=SOURCE,upload_id=o["upload_id"],
                            operator_id=stand.operator_id,runtime_stream_id=o["runtime_stream_id"])
    _need(m["classification"]=="synthetic_fixture" and m["file_sha256"]==plan["sha256"] and
          m["file_bytes"]==len(data) and m["row_count"]==3,"ingress_origin")
    obs=stand.observation(observation_id);f=stand.feedback(observation_id,1)
    _need(obs["attempt"]==1 and obs["outcome"]=="unknown_format" and obs["availability"]=="retained" and
          obs["pin"]==stand.active_pin() and f["outcome"]=="unknown_format" and f["status"] in ("awaiting_plan","open"),
          "pending_original_required")
    # Built-in synthetic demo only. Never fold unknown/custom existing owner
    # suites into documents labeled synthetic, even on the same source.
    baseline=deepcopy(baseline_examples())
    for e in baseline:e["scope"]=stand.scope
    frozen=stand.bundles.evidence(obs["pin"])["examples"]
    _need(stand.bundles.rules(obs["pin"])==baseline_rules().to_dict() and len(frozen)==len(baseline) and
          {e["id"]:e for e in frozen}=={e["id"]:e for e in baseline},"baseline_fixture_required")
    actual=stand.read_failed_input(observation_id,1,authorize_material=lambda x:x["feedback_ref"]==f["feedback_ref"])
    _need(actual==raw,"retained_original")
    return raw,obs,f


def _directory(stand,oid):
    d=stand.root/_SAMPLE/("research-"+validate_id(oid))
    d.mkdir(mode=0o700,exist_ok=True);return _private_dir(d)


def _write(d,name,doc):
    """Atomic immutable draft file, repeat identical bytes only."""
    body=canonical_json(doc);p=d/name
    if p.exists() or p.is_symlink():
        _need(_read_private(p)==body,"draft_conflict")
    else:
        tmp=d/(".research-"+str(uuid4())+".tmp")
        try:
            with os.fdopen(_owned_file(tmp,create=True),"wb") as f:
                f.write(body);f.flush();os.fsync(f.fileno())
            os.rename(tmp,p)
            fd=os.open(d,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        finally:
            if tmp.exists():tmp.unlink()
    return {"file":str(p),"sha256":_sha(body)}


def _captures(row):
    # Explicit fixture contract, not interpreted candidate output.
    return {k:{"state":"present","path":"/"+k,"value":row[k]} if k in row else
              {"state":"missing","path":"/"+k} for k in FIELDS}


def _record(**changes):
    row=json.loads(demo_record())
    row.update(changes)
    return row


def _raw(row):return json.dumps(row,separators=(",",":"))


def _parser_cases(prefix,provenance,user,size):
    yes=_record(user=user,object=prefix+"-doc",bytes=size)
    missing=_record(user=user,object=prefix+"-absent",bytes="0");del missing["user"]
    no=_raw(_record(kind="other",user=user,object=prefix+"-unrelated"))
    result=[]
    for name,category,row in (("valid","positive",yes),("optional","boundary",missing),("wrong-kind","negative",None)):
        raw=_raw(row) if row is not None else no
        expected={"outcome":"unique_match","captures":_captures(row),"residual":""} if row is not None else {
                  "outcome":"unknown_format","captures":None,"residual":raw}
        result.append({"id":prefix+"-"+name,"category":category,"raw":raw,"expected":expected,"provenance":provenance})
    trailing=_raw(yes)+" extra"
    result.append({"id":prefix+"-trailing","category":"negative","raw":trailing,
                   "expected":{"outcome":"unknown_format","captures":None,"residual":trailing},"provenance":provenance})
    return result


def prepare_parser(stand,observation_id):
    raw,obs,feedback=_fixture(stand,observation_id)
    d=_directory(stand,observation_id)
    # Predeclared native fixture controls, not a module's observed answers or
    # the built-in demo rule bodies. Original active controls stay exact.
    suite=deepcopy(stand.bundles.evidence(obs["pin"])["examples"])
    extra=deepcopy(demo_examples())
    for e in extra:
        e["scope"]=stand.scope;e["id"]="json-"+e["id"]
        if e["id"]=="json-trailing":e["expected"]["diagnostics"]=["parser.no_match"]
    # The separate unsupported sample is an independently declared negative
    # runtime control, not a second teaching plan or a fabricated success.
    extra.append({"id":"sample-unstructured","category":"negative",
                  "raw":_sample_bytes().splitlines()[2].decode("utf-8"),"source":SOURCE,
                  "scope":stand.scope,"observation_id":str(UUID(int=990,version=4)),
                  "expected":{"outcome":"unknown_format","diagnostics":["parser.no_match"]}})
    _need(not set(e["id"] for e in suite)&set(e["id"] for e in extra) and
          not set(e["raw"] for e in suite)&set(e["raw"] for e in extra),"previous_suite_conflict")
    suite+=extra
    plan={"version":"ares.parser.owner-plan/1","scope":stand.scope,"source":SOURCE,"operator_id":stand.operator_id,
        "observation_id":observation_id,"attempt":1,"feedback_ref":feedback["feedback_ref"],"runtime_pin":obs["pin"],
        "input_sha256":_sha(raw.encode()),"classification":"synthetic_fixture",
        # This is the proposed plan field. Authority occurs only when the
        # operator reviews the exact file and explicitly approves its SHA.
        "local_research_authorized":True,"target":{"rule_id":TARGETS["parser"],"version":"1.0.0","capture_schema":"1.0.0"},
        "objective":"exact_parser_captures_and_full_consumption",
        "training":[{"id":"retained","raw":raw,"provenance":"retained_observation"}],
        "controls":_parser_cases("sample-adaptive","owner_validation.synthetic","sample-teach-check","117"),
        "blind_controls":_parser_cases("sample-blind","owner_blind.synthetic","sample-blind-check","83"),
        "owner_contract":{"goal":"Extract the complete document_access record into typed capture slots.",
            "interface":"JSON object kind=document_access; exact timestamp,user,op,object,bytes capture names and source paths; user optional.",
            "success":"Complete record consumption; other kinds and incomplete framing remain unknown."}}
    # Verify the candidate-free draft satisfies the existing closed owner input
    # contract, not a publication gate and not permission to bind a task.
    body=canonical_json(plan)
    load_owner_plan(body,expected_sha256=_sha(body),scope=stand.scope,source=SOURCE,operator_id=stand.operator_id,
                    feedback=feedback,runtime_pin=obs["pin"],retained_raw=raw)
    assets={}
    for n in ("normalization","taxonomy"):
        catalog=[{k:v for k,v in a.items() if k!="domain"} for a in document_catalog() if a["domain"]==n]
        assets[n]=_write(d,n+"-catalog-draft.json",{"scope":stand.scope,"source":SOURCE,
            "operator_id":stand.operator_id,"owner":n,"catalog":catalog})
    return {"status":"prepared_not_approved","observation_id":observation_id,
            "feedback_ref":feedback["feedback_ref"],"plan":_write(d,"parser-owner-draft.json",plan),
            "suite":_write(d,"runtime-controls-draft.json",suite),"catalog_drafts":assets,"model_calls":0,
            "publication_authority":False,"activation_authority":False}


class _View:
    def __init__(self,parser,norm=None):self.parser,self.norm=parser,norm
    def to_dict(self):return {"parsers":[self.parser],"normalizers":[self.norm] if self.norm else [],"taxonomies":[]}


def _normalized(row,size):
    actor=row.get("user")
    vals={"event_time":("2026-03-10T10:15:00Z","timestamp",None,"timestamp","utc-timestamp"),
          "actor":(actor,"string",None,"user","nonempty-string"),"action":(row["op"],"string",None,"op","enum"),
          "document":(row["object"],"string",None,"object","nonempty-string"),"size_bytes":(size,"integer","bytes","bytes","uint-bytes")}
    if actor is None:del vals["actor"]
    return {"outcome":"normalized","diagnostics":[] if actor is not None else ["normalization.actor.missing"],
            "fields":{k:dict(zip(("value","type","unit","capture","operation"),v)) for k,v in vals.items()}}


def _classified(row,size):
    return {"outcome":"classified","diagnostics":[],"class_version":"1.0.0",
            "core":{"class":"document.read","event_time":"2026-03-10T10:15:00Z","action":"read",
                    "subject":row["user"],"object":row["object"]},
            "module":{"id":"document","version":"1.0.0","fields":{"size":size}},
            "sources":{"core.class":"op","core.event_time":"timestamp","core.action":"op","core.subject":"user",
                       "core.object":"object","module.size":"bytes"}}


def _cases(owner,p,n,up):
    view=_View(p,n)
    def observe(row):
        result=parse(view,_raw(row),SOURCE)
        _need(result["outcome"]=="unique_match" and result["parser"]==ref(p) and result["captures"]==_captures(row),
              "upstream_capture_contract")
        if n is not None:
            result=normalize(view,result)
            expected=_normalized(row,int(row["bytes"]))
            actual={k:{**{f:v[f] for f in ("value","type","unit")},"capture":v["lineage"]["capture"],
                       "operation":v["lineage"]["operation"]} for k,v in result["values"].items()}
            _need(result["outcome"]==expected["outcome"] and result["normalization"]==ref(n) and
                  result["diagnostics"]==expected["diagnostics"] and actual==expected["fields"],"upstream_semantic_contract")
        return result
    def envelope(i,row):
        return {"observation_id":str(UUID(int=i,version=4)),"scope":deepcopy(up["scope"]),"upstream_ref":deepcopy(up),"stage":observe(row)}
    training=[envelope(700+i,row) for i,row in enumerate((_record(user="sample-train",object="sample-trained",bytes="99"),
                                                          _record(user="sample-train",op="list",object="sample-listed",bytes="5")))]
    yes=_record(user="sample-frozen",object="sample-check",bytes="128")
    zero=_record(user="sample-bound",object="sample-zero",bytes="0")
    absent=_record(user="sample-absent",object="sample-missing");del absent["user"]
    if owner=="normalization":
        def fail(reason):return {"outcome":"normalization_error","diagnostics":["normalization."+reason]}
        rows=[("valid","positive",yes,_normalized(yes,128)),("zero","boundary",zero,_normalized(zero,0)),
              ("absent","boundary",absent,_normalized(absent,2048)),
              ("overflow","negative",_record(bytes="9007199254740992"),fail("size_bytes.range")),
              ("unknown-enum","negative",_record(op="rename"),fail("action.unknown_enum")),
              ("no-zone","negative",_record(timestamp="2026-03-10T10:15:00"),fail("event_time.timestamp_context_or_format"))]
    else:
        def fail(reason):return {"outcome":"taxonomy_error","diagnostics":["taxonomy."+reason]}
        rows=[("valid","positive",yes,_classified(yes,128)),("zero","boundary",zero,_classified(zero,0)),
              ("missing-role","negative",absent,fail("missing_capability")),
              ("not-in-class","negative",_record(op="list"),fail("no_class"))]
    frozen=[{"id":"sample-"+name,"category":cat,"upstream":envelope(800+i,row),"expected":expected}
            for i,(name,cat,row,expected) in enumerate(rows)]
    return training,frozen


def _catalog(svc,owner,refs):
    _need(type(refs) is list and len(refs)==2,"catalog_refs")
    expected={a["id"]:a for a in document_catalog() if a["domain"]==owner}
    seen=set()
    for pin in refs:
        rec=svc.reader.read(pin);k=pin["id"]
        _need(pin["scope"]==svc.scope and pin["domain"]==owner and k in expected and k not in seen and
              svc.reader.head(pin["kind"],k,domain=owner)==pin and pin["kind"]==expected[k]["kind"] and
              pin["version"]==expected[k]["version"] and rec["content"]==expected[k]["content"],"catalog_release")
        seen.add(k)
    return refs


def prepare_downstream(svc,host,owner,catalog_refs):
    _need(type(host) is StandCoordinationHost and host.svc is svc and owner in ("normalization","taxonomy"),"owner")
    c=svc._case(host.doc["stand_case_id"]);oid=c["feedback"]["observation_id"]
    raw,_,feedback=_fixture(svc.stand,oid);status=host.status();stage=status["stages"]
    prev="parser" if owner=="normalization" else "normalization"
    _need(stage[prev]["phase"]=="release_accepted" and stage["parser"]["phase"]=="release_accepted" and
          stage[owner]["phase"]=="not_approved","accepted_upstream_required")
    p_ref=stage["parser"]["release_ref"];parser=svc.reader.read(p_ref)["content"]
    up=stage[prev]["release_ref"]
    n=svc.reader.read(up)["content"] if owner=="taxonomy" else None
    _need(parser["id"]==TARGETS["parser"] and parser["format"]=="ares.parser/1.0.0" and
          (n is None or (n["id"]==TARGETS["normalization"] and n["format"]=="ares.normalization/1.0.0")),"source_contract")
    refs=_catalog(svc,owner,catalog_refs)
    training,frozen=_cases(owner,parser,n,up)
    row=json.loads(raw)
    if owner=="normalization":
        caps=[{"kind":"extraction.capture","field":k,"required":k!="user"} for k in FIELDS]
        expected={"outcome":"unique_match","captures":_captures(row)}
    else:
        caps=[{"kind":"semantic.field","field":"size_bytes","type":"integer","unit":"bytes","required":True,"canonical":None},
              {"kind":"semantic.field","field":"action","type":"string","unit":None,"required":True,"canonical":"read"},
              {"kind":"semantic.field","field":"event_time","type":"timestamp","unit":None,"required":True,"canonical":None},
              {"kind":"semantic.field","field":"document","type":"string","unit":None,"required":True,"canonical":None},
              {"kind":"semantic.field","field":"actor","type":"string","unit":None,"required":False,"canonical":None}]
        expected={"outcome":"normalized","values":{k:{f:v[f] for f in ("type","unit","value")}
                   for k,v in _normalized(row,57)["fields"].items()}}
    doc={"format":DOWNSTREAM_FORMAT,"scope":svc.scope,"source":SOURCE,"operator_id":svc.stand.operator_id,
         "stand_case_id":c["case_id"],"coordination_case_id":host.cid,"owner":owner,"rule_id":TARGETS[owner],
         "version":"1.0.0","upstream_ref":up,"catalog_refs":refs,"training":training,"frozen":frozen,
         "required_capabilities":caps,"upstream_expected":expected}
    return {"status":"prepared_not_approved","owner":owner,"coordination_case_id":host.cid,"upstream_ref":up,
            "owner_plan":_write(_directory(svc.stand,oid),owner+"-owner-draft.json",doc),"model_calls":0,
            "publication_authority":False,"activation_authority":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--root",type=Path,required=True);p.add_argument("--runtime",type=Path)
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("prepare-parser");a.add_argument("--observation-id",required=True)
    a=sub.add_parser("prepare-downstream");a.add_argument("--case-id",required=True)
    a.add_argument("--owner",choices=("normalization","taxonomy"),required=True)
    a.add_argument("--catalog-refs",type=Path,required=True);a.add_argument("--sha256",required=True)
    a=p.parse_args(argv)
    try:
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
            if a.command=="prepare-parser":result=prepare_parser(stand,a.observation_id)
            else:
                with StandResearch(stand) as svc,StandCoordinationHost(svc,a.case_id) as host:
                    result=prepare_downstream(svc,host,a.owner,_document(_read_private(a.catalog_refs),a.sha256))
        print(canonical_json(result).decode(),flush=True);return 0
    except SampleResearchError as e:
        print(canonical_json({"error":str(e)}).decode(),flush=True);return 1
    except Exception:
        print('{"error":"sample_research.failed_closed"}',flush=True);return 1


if __name__=="__main__":raise SystemExit(main())
