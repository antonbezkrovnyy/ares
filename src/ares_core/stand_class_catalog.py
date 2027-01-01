"""Exact semantic class and v1.2 source binding imports for private RuntimeStand.

Separate owner-approved documents; no model dispatch, upgrading a class family,
automatic mapping publication, F07 admission, activation or feedback resolution.
"""
from __future__ import annotations
from .contracts import canonical_json,content_digest
from .domains.rules import ref
from .downstream_checks import check_catalog,gaps
from .downstream_research import _parser_for
from .semantic_class import (CLASS_FORMAT,SOURCE_FORMAT,CONTROLS_FORMAT,
    class_id,class_definition_shape,class_control_report,verify_class_dependencies,verify_class_definition,check_source_binding,MAX_CLASS_MODULES)

CLASS_PURPOSE="owner_semantic_class_controls"
SOURCE_PURPOSE="owner_semantic_class_source"
SOURCE_PROOF="ares.local.semantic-class-source/1"
CHECKS=("positive","negative","boundary","regression")


def _json(x):return canonical_json(x).decode()
def _need(ok,code):
    from .stand_research import _need as need
    need(ok,code)
def _keys(doc,fields):
    from .stand_research import _keys as keys
    keys(doc,fields)
def _document(body,digest):
    from .stand_research import _document as document
    return document(body,digest)


def current_record(reader,pin,*,scope,domain=None,kind=None,validator=None,policy=None):
    """Read exact published body and current head. Receipt gate identity is
    required where a semantic asset is used as independently verified proof."""
    _need(type(pin) is dict and pin.get("scope")==scope and
          (domain is None or pin.get("domain")==domain) and
          (kind is None or pin.get("kind")==kind),"class_release_scope")
    rec=reader.read(pin)
    _need(rec["ref"]==pin and type(rec["ordinal"]) is int and rec["ordinal"]>0 and
          reader.head(pin["kind"],pin["id"],domain=pin["domain"])==pin,"class_release_stale")
    if validator is not None:
        receipt=reader.release_receipt(pin)
        _need(receipt["passed"] is True and receipt["validator"]==validator and receipt["policy"]==policy
              and all(receipt["checks"].values()),"class_release_gate")
    return rec


def current_closure(reader,pin,*,scope,max_refs=256):
    """Exact current transitive registry closure, never substitute newest.
    Bounded by existing K01 graph representation; no model/tool budget."""
    visited={};pending=[pin]
    while pending:
        target=pending.pop();key=_json(target)
        if key in visited:continue
        _need(len(visited)<max_refs,"class_release_closure")
        rec=current_record(reader,target,scope=scope);visited[key]=rec;pending.extend(rec["dependencies"])
    return visited


def module_records(reader,refs,scope):
    _need(type(refs) is list and 1<=len(refs)<=MAX_CLASS_MODULES and len(set(map(_json,refs)))==len(refs),"class_module_refs")
    rows=[]
    for pin in refs:
        rec=current_record(reader,pin,scope=scope,domain="taxonomy",kind="dictionary",
            validator="taxonomy-module/1.0.0",policy="owner-module-controls/1.0.0")
        _need(rec["content"].get("format")=="ares.taxonomy.module/1.0.0" and not rec["dependencies"],
              "class_module_refs")
        rows.append(rec)
    return rows


def class_record(reader,pin,module_refs,scope):
    rec=current_record(reader,pin,scope=scope,domain="taxonomy",kind="dictionary",
        validator="taxonomy-class/1.0.0",policy="owner-class-controls/1.0.0")
    _need(rec["content"].get("format")==CLASS_FORMAT,"class_release_format")
    modules=module_records(reader,module_refs,scope)
    verify_class_dependencies(rec,modules)
    return rec,modules


def source_view(reader,source_record,class_release_ref,module_refs,normalization_release_ref,*,scope,source):
    """Read exact owner source interface and class definition release. A
    source dictionary contract is not an executable mapping gate itself.
    Existing K04/K06 execute the actual rule. Graph/chain assets remain exact
    release closure, never replaced with terminal-only execution semantics."""
    cls,modules=class_record(reader,class_release_ref,module_refs,scope)
    cat=check_catalog("taxonomy",[source_record,cls,*modules])
    normal=current_record(reader,normalization_release_ref,scope=scope,domain="normalization",kind="rule")
    closure=current_closure(reader,normalization_release_ref,scope=scope)
    parser=_parser_for("taxonomy",normal,lambda r:closure[_json(r)])
    _need(parser["content"]["source"]==source and source_record["content"]["source_id"]==source,
          "class_source_scope")
    check_source_binding(cat,normal["content"],parser["content"])
    # Interface checks concern declared terminal fields only. Do not infer
    # values from field availability, or treat a chain as one operation.
    _need(not gaps("taxonomy",normal["content"],cat),"class_source_interface_gap")
    return cat,normal,parser


def _owner_header(svc,doc):
    _need(doc["scope"]==svc.scope and doc["source"]==svc.stand.source and
          doc["operator_id"]==svc.stand.operator_id,"catalog_scope")


def publish_semantic_class(svc,body,digest):
    doc=_document(body,digest)
    _keys(doc,"scope source operator_id definition module_refs controls");_owner_header(svc,doc)
    d,refs,controls=doc["definition"],doc["module_refs"],doc["controls"]
    class_definition_shape(d)
    rows=module_records(svc.reader,refs,svc.scope)
    pseudo={"ref":{"scope":svc.scope,"domain":"taxonomy","kind":"dictionary",
                    "id":class_id(d["id"]),"version":d["version"]},"content":d,"dependencies":refs}
    verify_class_dependencies(pseudo,rows)
    # Validate independent frozen document before creating durable evidence.
    _need(all(class_control_report(d,controls,scope=svc.scope,
              target={k:d[k] for k in ("id","version")}).values()),"class_controls")
    writer=svc._actor("taxonomy","researcher");pub=svc._actor("taxonomy","publisher")
    key=content_digest(controls)
    proof=writer.record_evidence("semantic-class-controls."+key,kind="controls",content=controls,
                                 operation_id="freeze-semantic-class."+key)
    svc._trust(proof,CLASS_PURPOSE)
    r=writer.stage(kind="dictionary",id=class_id(d["id"]),version=d["version"],title=d["id"],
        description=d["description"],tags=["taxonomy","semantic-class"],content=d,
        dependencies=refs,evidence=[proof],operation_id="stage-semantic-class."+digest)
    head=writer.head("dictionary",r["id"])
    _need(head is None or head==r,"catalog_upgrade_requires_reconcile")
    actual=pub.publish(r,expected_head=None,operation_id="publish-semantic-class."+r["digest"])
    _need(actual==r,"class_publication_identity")
    found,_=class_record(svc.reader,r,refs,svc.scope)
    _need(found["content"]==d,"class_publication_identity")
    return {"published":r,"native":ref(d),"module_refs":sorted(refs,key=_json),
            "validation":"independent_semantic_class_controls","model_calls":0,"activated":False}


def publish_semantic_source(svc,doc,digest):
    _keys(doc,"scope source operator_id owner class class_release_ref module_refs normalization_release_ref")
    _owner_header(svc,doc);_need(doc["owner"]=="taxonomy","catalog_scope")
    src=doc["class"];cr=doc["class_release_ref"];refs=doc["module_refs"];nr=doc["normalization_release_ref"]
    _need(src["format"]==SOURCE_FORMAT,"class_source_format")
    deps=[cr,*refs]
    _need(len(set(map(_json,deps)))==len(deps),"class_source_dependencies")
    pseudo={"ref":{"scope":svc.scope,"domain":"taxonomy","kind":"dictionary",
                    "id":src["contract_id"],"version":src["contract_version"]},
            "content":src,"dependencies":deps}
    _,normal,parser=source_view(svc.reader,pseudo,cr,refs,nr,scope=svc.scope,source=svc.stand.source)
    proof_doc={"format":SOURCE_PROOF,"scope":svc.scope,"source":svc.stand.source,"operator_id":svc.stand.operator_id,
               "class":src,"class_release_ref":cr,"module_refs":sorted(refs,key=_json),
               "normalization_release_ref":normal["ref"],"parser_release_ref":parser["ref"]}
    writer=svc._actor("taxonomy","researcher");pub=svc._actor("taxonomy","publisher")
    key=content_digest(proof_doc)
    proof=writer.record_evidence("semantic-class-source."+key,kind="research",content=proof_doc,
                                 operation_id="freeze-semantic-class-source."+key)
    svc._trust(proof,SOURCE_PURPOSE)
    r=writer.stage(kind="dictionary",id=src["contract_id"],version=src["contract_version"],
        title=src["contract_id"],description="Owner-approved exact semantic class source binding",
        tags=sorted({svc.stand.source,"taxonomy","class-source"}),content=src,dependencies=deps,
        evidence=[proof],operation_id="stage-semantic-class-source."+digest)
    head=writer.head("dictionary",r["id"])
    _need(head is None or head==r,"catalog_upgrade_requires_reconcile")
    actual=pub.publish(r,expected_head=None,operation_id="publish-semantic-class-source."+r["digest"])
    _need(actual==r,"class_publication_identity")
    found=current_record(svc.reader,r,scope=svc.scope,domain="taxonomy",kind="dictionary",
                         validator="local.semantic.class.source.exact",policy="local.owner.semantic.class.source.v1")
    source_view(svc.reader,found,cr,refs,nr,scope=svc.scope,source=svc.stand.source)
    _need(found["content"]==src,"class_publication_identity")
    return {"published":[r],"class_release_ref":cr,"module_refs":sorted(refs,key=_json),
            "normalization_release_ref":nr,"validation":"owner_semantic_class_source_contract",
            "model_calls":0,"activated":False}


def gate_asset(svc,ctx):
    rec=ctx["candidate"];kind=rec["content"].get("format")
    if kind==CLASS_FORMAT:
        # K01 context freezes current module refs and alias peers under CAS,
        # while independent owner controls validate the abstract class behavior.
        try:module_records(svc.reader,rec["dependencies"],svc.scope)
        except (KeyError,TypeError,ValueError):
            return {"passed":False,"checks":dict.fromkeys(CHECKS,False),
                    "validator":"taxonomy-class/1.0.0","policy":"owner-class-controls/1.0.0"}
        return verify_class_definition(ctx,trusted_controls=svc._trusted(CLASS_PURPOSE))
    if kind!=SOURCE_FORMAT:return None
    ok=False
    try:
        proof,=ctx["evidence"];d=proof["content"]
        _keys(d,"format scope source operator_id class class_release_ref module_refs normalization_release_ref parser_release_ref")
        _owner_header(svc,d)
        _need(d["format"]==SOURCE_PROOF and proof["ref"] in svc._trusted(SOURCE_PURPOSE) and d["class"]==rec["content"]
              and proof["ref"]["kind"]=="research" and not ctx["impacted"] and ctx["previous"] is None,
              "class_source_proof")
        expected=sorted([d["class_release_ref"],*d["module_refs"]],key=_json)
        _need(sorted(rec["dependencies"],key=_json)==expected and
              sorted([x["ref"] for x in ctx["dependencies"]],key=_json)==expected,"class_source_dependencies")
        check_catalog("taxonomy",[rec,*ctx["dependencies"]])
        _,normal,parser=source_view(svc.reader,rec,d["class_release_ref"],d["module_refs"],
            d["normalization_release_ref"],scope=svc.scope,source=svc.stand.source)
        ok=(normal["ref"]==d["normalization_release_ref"] and parser["ref"]==d["parser_release_ref"])
    except (KeyError,TypeError,ValueError):pass
    return {"passed":bool(ok),"checks":dict.fromkeys(CHECKS,bool(ok)),
            "validator":"local.semantic.class.source.exact","policy":"local.owner.semantic.class.source.v1"}


def verify_xp_class(svc,body,digest):
    """Private owner-approved verification request, no artifact mutation."""
    from .bundle_registry import BundleRegistry
    from .mp_xp_class_metadata import verify_class_target_metadata
    doc=_document(body,digest)
    _keys(doc,"scope source operator_id pin candidate approval");_owner_header(svc,doc)
    readonly=BundleRegistry(svc.stand.bundles.path,None,mode="read_export")
    return verify_class_target_metadata(svc.reader,readonly,doc["pin"],doc["candidate"],doc["approval"],
        approved_approval_digest=content_digest(doc["approval"]))
