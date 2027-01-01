"""Separate exact ARES class metadata verification for an MP XP candidate.

Manual XP target projection remains valid without class claims. This path
does not modify a formula or infer mandatory fields from a semantic class.
It verifies explicit owner-bound action provenance under one exact class
condition; source-wide action claims need an exhaustive proven condition and
no target control outside that class. It never establishes full native
Taxonomy or vendor SDK equivalence.
"""
from __future__ import annotations
from .bundle_registry import BundleRegistry,BundleError,_require
from .contracts import canonical_json,content_digest,digest_bytes
from .domains import RuleSet,ref
from .downstream_research import PUB_GATE_MULTI
from .mp_xp_export import FORMAT as XP_FORMAT,PRODUCT_VERSION,compile_xp,ENUMS,_mapped_projection
from .stand_class_catalog import current_record,current_closure,source_view
from .semantic_class import SOURCE_FORMAT,MAX_CLASS_MODULES
from .siem_handoff import _snapshot,_stage_projection
from .normalization_chain import CHAIN_RULE_FORMAT
from .mp_xp_chain import chain_authority,terminal_domain
from .mp_xp_class_gate import selected_class,matches_frozen_class

FORMAT="ares.mp-siem-xp-class-metadata/1.0.0"
APPROVAL_FORMAT="ares.mp-siem-xp-class-approval/1.0.0"


def _refs(rows):return sorted(map(canonical_json,rows))


def verify_class_target_metadata(reader,bundles,pin,candidate,approval,*,approved_approval_digest):
    """Owner-approved exact IDs/hashes, current K01 source/class/module/rule
    closure, and read-only admitted F07 bundle. No model/vendor execution."""
    try:
        _require(type(bundles) is BundleRegistry and bundles.mode=="read_export","xp.class_bundle")
        pin=_snapshot(pin);candidate=_snapshot(candidate);a=_snapshot(approval)
        fields={"format","scope","source_id","bundle_id","xp_candidate_id","mapping_digest",
                "taxonomy_release_ref","source_catalog_ref","class_release_ref","module_release_refs",
                "normalization_release_ref","source_wide_action"}
        _require(type(a) is dict and set(a)==fields and a["format"]==APPROVAL_FORMAT
            and content_digest(a)==approved_approval_digest and type(a["source_wide_action"]) is bool
            and a["scope"]==reader.scope==pin["scope"] and a["source_id"]==pin["source_id"]
            and a["bundle_id"]==pin["bundle_id"],"xp.class_approval")
        m=candidate["manifest"];mapping=candidate["mapping"];cases=candidate["sdk_replay_cases"]
        _require(m["format"]==XP_FORMAT and m["product_version"]==PRODUCT_VERSION and
            m["status"]=="candidate_unverified" and m["sdk_verified"] is False and
            m["data_class"]=="owner_attested_synthetic_only" and m["source_id"]==a["source_id"] and
            m["bundle_id"]==pin["bundle_id"] and m["candidate_id"]==a["xp_candidate_id"] and
            content_digest({k:v for k,v in m.items() if k!="candidate_id"})==a["xp_candidate_id"] and
            m["mapping_digest"]==a["mapping_digest"]==content_digest(mapping) and
            m["sdk_replay_cases_digest"]==content_digest(cases) and
            m["formula_sha256"]==digest_bytes(candidate["formula"].encode("utf-8")),"xp.class_candidate")
        native=RuleSet.from_dict(bundles.rules(pin));data=native.to_dict();evidence=bundles.evidence(pin)
        authority=None
        if any(n["format"]==CHAIN_RULE_FORMAT for n in data["normalizers"]):
            cp=m["chain_proof"]
            authority=chain_authority(reader,native,pin,cp["approval"],approved_digest=cp["approval_digest"],mapping_digest=m["mapping_digest"],
                                      stage_controls_digest=m["stage_controls_digest"],target_controls_digest=m["target_controls_digest"])
            _require(authority.proof==cp,"xp.class_chain_proof")
        else:_require("chain_proof" not in m,"xp.class_chain_proof")
        _require(evidence["gate"]["passed"] is True and m["rules_digest"]==native.digest==evidence["manifest"]["rules_digest"]
            and m["examples_digest"]==evidence["manifest"]["examples_digest"]
            and compile_xp(native,mapping,chain_authority=authority)==candidate["formula"],"xp.class_candidate")
        scope=a["scope"];tr=a["taxonomy_release_ref"];sr=a["source_catalog_ref"];cr=a["class_release_ref"]
        nr=a["normalization_release_ref"];mrs=a["module_release_refs"]
        _require(type(mrs) is list and 1<=len(mrs)<=MAX_CLASS_MODULES and len(set(map(canonical_json,mrs)))==len(mrs),"xp.class_refs")
        tax=current_record(reader,tr,scope=scope,domain="taxonomy",kind="rule",
            validator=PUB_GATE_MULTI,policy="owner-pinned-local/1.1.0")
        source=current_record(reader,sr,scope=scope,domain="taxonomy",kind="dictionary",
            validator="local.semantic.class.source.exact",policy="local.owner.semantic.class.source.v1")
        _require(source["content"]["format"]==SOURCE_FORMAT and _refs(tax["dependencies"])==_refs([nr,sr,cr,*mrs]),
            "xp.class_refs")
        closure=current_closure(reader,tr,scope=scope)
        cat,n,p=source_view(reader,source,cr,mrs,nr,scope=scope,source=a["source_id"])
        cls=cat["semantic_class"];rule=tax["content"];src=cat["class"]
        _require(rule["format"]=="ares.taxonomy/1.1.0" and
            (rule["class_id"],rule["class_version"],rule["condition"],rule["core"],rule["modules"])==
            (src["id"],src["version"],src["condition"],src["roles"],src["modules"]) and
            rule["normalization"]==ref(n["content"]) and mapping["normalization"]==ref(n["content"])
            and mapping["parser"]==ref(p["content"]) and
            any(r==rule for r in data["taxonomies"]) and data["normalizers"]==[n["content"]]
            and data["parsers"]==[p["content"]] and
            _refs(ref(x) for x in data["module_definitions"])==_refs(ref(x) for x in cat["module_definitions"]),
            "xp.class_native")
        # Only direct action identity from the precise class role is supported.
        # Never derive object/status/vendor/importance from class names or aliases.
        action=next(r for r in mapping["fields"] if r["target"]=="action")
        _require(action["kind"]=="normalized" and action["field"]==src["roles"]["action"] and
                  action["required"] is True and set(cls["actions"])<=ENUMS["action"],"xp.class_action")
        action_field=next(f for f in n["content"]["fields"] if f["name"]==action["field"])
        condition_field=next(f for f in n["content"]["fields"] if f["name"]==src["condition"]["field"])
        exhaustive=(condition_field["required"] is True and terminal_domain(condition_field)=={src["condition"]["equals"]} and action_field["required"] is True)
        selected=selected_class(native,mapping)
        _require(m.get("native_class_filter")==mapping.get("class_filter") and (selected is None or selected==rule),"xp.class_candidate")
        # The exact admitted owner controls provide a separate bounded check;
        # an MP event for a native no-class case cannot be called this class.
        by_id={ex["id"]:ex for ex in evidence["examples"]};outside=0;seen=set();emitted=0
        _require([row["id"] for row in cases]==[ex["id"] for ex in evidence["examples"]],"xp.class_controls")
        stage_controls=[];target_controls=[]
        for row in cases:
            ex=by_id[row["id"]]
            _require(row["id"] not in seen and row["raw_sha256"]==digest_bytes(ex["raw"].encode("utf-8")) and
                     row["raw"]==ex["raw"],"xp.class_controls");seen.add(row["id"])
            # Do not trust an owner-supplied self-hashed package to assert
            # arbitrary held-out outputs. Re-evaluate the exact admitted
            # native stage and explicit target mapping, then check the frozen
            # owner control digests and order. No XP output is used as oracle.
            actual_stage=_stage_projection(native,ex)
            actual_target=_mapped_projection(actual_stage,mapping["fields"])
            if selected is not None and not matches_frozen_class(native,ex,selected):actual_target=None
            _require(canonical_json(row["expected"])==canonical_json(actual_target),"xp.class_target_control_mismatch")
            stage_controls.append({"id":row["id"],"raw_sha256":row["raw_sha256"],
                                   "category":row["stage_category"],"expected":actual_stage})
            target_controls.append({k:row[k] for k in ("id","raw_sha256","expected")})
            if row["expected"] is None:continue
            emitted+=1
            good=(ex["expected"]["outcome"]=="complete" and ex["expected"]["core"]["class"]==cls["id"] and
                  ex["expected"]["core"]["action"]==row["expected"]["action"] and row["expected"]["action"] in cls["actions"])
            if not good:outside+=1
        _require(seen==set(by_id) and emitted>0 and content_digest(stage_controls)==m["stage_controls_digest"] and
                 content_digest(target_controls)==m["target_controls_digest"],"xp.class_controls")
        if a["source_wide_action"]:_require(exhaustive and outside==0,"xp.class_scope_not_proven")
        result={"format":FORMAT,"status":"class_target_metadata_verified","scope":scope,"source_id":a["source_id"],
            "bundle_id":pin["bundle_id"],"xp_candidate_id":m["candidate_id"],"mapping_digest":m["mapping_digest"],
            "approval_digest":approved_approval_digest,"taxonomy_release_ref":tr,"source_catalog_ref":sr,"class_release_ref":cr,
            "module_release_refs":mrs,"normalization_release_ref":nr,"parser_release_ref":p["ref"],
            "closure":[rec["ref"] for _,rec in sorted(closure.items())],"class_ref":ref(cls),"class_condition":src["condition"],
            "class_action_field":action["field"],"class_actions":cls["actions"],"target_action_provenance":"direct_normalized_class_role",
            "source_wide_action_claim":a["source_wide_action"],"condition_exhaustive":bool(exhaustive),
            "frozen_target_events":emitted,"frozen_target_events_outside_class":outside,
            "native_taxonomy_equivalence":False,"sdk_verified":False,"product_imported":False,
            "other_target_fields":"explicit_owner_mapping_not_class_inferred"}
        result["metadata_digest"]=content_digest(result)
        # Currentness is checked again after potentially expensive native
        # compile and exact case comparison, no effect or publication.
        for rec in closure.values():current_record(reader,rec["ref"],scope=scope)
        return result
    except BundleError:raise
    except Exception:raise BundleError("xp.class_metadata_invalid") from None
