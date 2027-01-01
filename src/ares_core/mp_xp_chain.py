"""Exact owner-published chain closure and guarded MP 28.0 step lowering.

Only the literal-template ASCII source subset can enter this path. No XP
compiler/product equivalence is claimed. The native RuleSet is authoritative;
its terminal projection is never executed as a substitute for all steps.
"""
from __future__ import annotations
from copy import deepcopy
from dataclasses import dataclass
from .bundle_registry import BundleError,_require
from .contracts import canonical_json,content_digest
from .contracts_schema import MAX_INT
from .domains import RuleSet,ref
from .domains.rules import TYPES
from .knowledge_registry import KnowledgeSession
from .normalization_chain import CHAIN_RULE_FORMAT,CHAIN_PROFILE_FORMAT,catalog_pin,chain_scope
from .normalization_knowledge import (SEMANTIC,LOOKUP,TRANSFORM,GATE_VERSION,dependencies,lower_profile)

APPROVAL_FORMAT="ares.mp-siem-xp-chain-approval/1.0.0"
PROOF_FORMAT="ares.mp-siem-xp-chain-proof/1.0.0"
_GATE_POLICY="owner-independent-normalization-controls/1.0.0"
_CHECKS={"positive","negative","boundary","regression"}


def _key(x):return canonical_json(x)
def _refs(rows):return sorted(map(_key,rows))


def _record(reader,pin,scope):
    _require(type(pin) is dict and pin.get("scope")==scope,"xp.chain_scope")
    row=reader.read(pin)
    _require(row["ref"]==pin and type(row["ordinal"]) is int and row["ordinal"]>0 and
             reader.head(pin["kind"],pin["id"],domain=pin["domain"])==pin,"xp.chain_stale_release")
    receipt=reader.release_receipt(pin)
    _require(receipt["passed"] is True and set(receipt["checks"])==_CHECKS and all(receipt["checks"].values()),"xp.chain_release_gate")
    if pin["domain"]=="normalization":
        _require(receipt["validator"]==GATE_VERSION and receipt["policy"]==_GATE_POLICY,"xp.chain_release_gate")
    return row,receipt


@dataclass(frozen=True)
class ChainAuthority:
    """Trusted local capability; reconstructed from actual K01 on every use."""
    reader:KnowledgeSession
    approval:dict
    approved_digest:str
    proof:dict


def chain_authority(reader,rules,pin,approval,*,approved_digest,mapping_digest,stage_controls_digest,target_controls_digest):
    """Independently read exact published assets and re-lower native profile.

    Both current heads and actual positive/negative/boundary/regression owner
    receipts must agree. Raw evidence is never exported; the proof carries only
    exact release identities and canonical receipt digests.
    """
    try:
        _require(type(reader) is KnowledgeSession and type(rules) is RuleSet,"xp.chain_authority")
        a=deepcopy(approval);scope=pin["scope"];source=pin["source_id"]
        keys={"format","scope","source_id","bundle_id","rules_digest","normalization_release_ref","profile_release_ref",
              "mapping_digest","stage_controls_digest","target_controls_digest"}
        _require(type(a) is dict and set(a)==keys and a["format"]==APPROVAL_FORMAT and content_digest(a)==approved_digest and
            a["scope"]==scope==reader.scope and a["source_id"]==source and a["bundle_id"]==pin["bundle_id"] and
            a["rules_digest"]==rules.digest and a["mapping_digest"]==mapping_digest and
            a["stage_controls_digest"]==stage_controls_digest and a["target_controls_digest"]==target_controls_digest,"xp.chain_approval")
        d=rules.to_dict();_require(len(d["parsers"])==len(d["normalizers"])==1,"xp.chain_rules")
        p,n=d["parsers"][0],d["normalizers"][0]
        _require(n["format"]==CHAIN_RULE_FORMAT and chain_scope(n)==scope and n["primitive_catalog"]==catalog_pin() and
                 p["source"]==source and p["codec"]=="literal-template","xp.chain_unsupported_parser")
        nr,pr=a["normalization_release_ref"],a["profile_release_ref"]
        recs,receipts={},{};visiting=set()
        def visit(r):
            key=_key(r)
            if key in recs:return recs[key]
            _require(key not in visiting and len(recs)+len(visiting)<256,"xp.chain_closure")
            visiting.add(key);row,receipt=_record(reader,r,scope)
            _require(r["domain"] in ("parser","normalization"),"xp.chain_closure")
            for dep in row["dependencies"]:visit(dep)
            visiting.remove(key);recs[key]=row;receipts[key]=receipt;return row
        norm=visit(nr);profile=visit(pr)
        _require(nr["domain"]=="normalization" and nr["kind"]=="rule" and norm["content"]==n and
                 pr["domain"]=="normalization" and pr["kind"]=="component" and profile["content"]["format"]==CHAIN_PROFILE_FORMAT,
                 "xp.chain_release_binding")
        body=profile["content"];parser_pin=body["parser"]
        _require(_refs(norm["dependencies"])==_refs([parser_pin,pr]) and _refs(profile["dependencies"])==_refs(dependencies(body,scope)) and
                 recs[_key(parser_pin)]["content"]==p,"xp.chain_release_binding")
        # Re-lower from exact K01 bodies, not from the embedded terminal field.
        _require(lower_profile(body,scope,lambda r:recs[_key(r)])==n,"xp.chain_native_lowering")
        for key,row in recs.items():
            r=row["ref"];doc=row["content"]
            if r==nr or r==parser_pin:continue
            _require(doc["format"] in (CHAIN_PROFILE_FORMAT,SEMANTIC,TRANSFORM,LOOKUP) and
                     _refs(row["dependencies"])==_refs(dependencies(doc,scope)),"xp.chain_release_binding")
        proof={"format":PROOF_FORMAT,"approval":a,"approval_digest":approved_digest,"primitive_catalog":catalog_pin(),
               "closure":[{"ref":recs[k]["ref"],"release_receipt_digest":content_digest(receipts[k])} for k in sorted(recs)]}
        return ChainAuthority(reader,a,approved_digest,proof)
    except BundleError:raise
    except Exception:raise BundleError("xp.chain_authority") from None


def require_chain(authority,rules,*,mapping_digest=None,pin=None,stage_controls_digest=None,target_controls_digest=None):
    _require(type(authority) is ChainAuthority,"xp.chain_authority_required")
    a=authority.approval
    p=pin or {"scope":a["scope"],"source_id":a["source_id"],"bundle_id":a["bundle_id"]}
    check=chain_authority(authority.reader,rules,p,a,approved_digest=authority.approved_digest,
         mapping_digest=mapping_digest if mapping_digest is not None else a["mapping_digest"],
         stage_controls_digest=stage_controls_digest if stage_controls_digest is not None else a["stage_controls_digest"],
         target_controls_digest=target_controls_digest if target_controls_digest is not None else a["target_controls_digest"])
    _require(check.proof==authority.proof,"xp.chain_release_changed")
    return deepcopy(check.proof)


def terminal_domain(field):
    """Finite reachable string output domain, or None for unbounded string.

    Previous enum choices restrict later keys; an identity step preserves the
    finite set. Numeric/timestamp terminals are not enum domains.
    """
    domain=None
    for st in field.get("steps",[field]):
        op=st["operation"]
        if op=="enum":
            m=st["mapping"];domain=set(m.values()) if domain is None else {m[v] for v in domain if v in m}
        elif op!="nonempty-string":return None
    return domain


def identity_chain(field):
    return all(st["operation"]=="nonempty-string" for st in field.get("steps",[field]))


def normalize_chain_ast(b,n,captures):
    # Lazy import permits mp_xp_export to own the common closed AST.
    from .mp_xp_export import (lit,nonempty,le,length,eq,ne,Stmt,_unsigned,_timestamp)
    normalized={};limit=lit(n["chain_policy"]["max_intermediate_utf8_bytes"])
    for f in n["fields"]:
        result=b.temp(lit(None));value=captures[f["capture"]];begin=len(b.rows)
        for st in f["steps"]:
            op=st["operation"]
            # The literal parser guarantees printable ASCII, and all enum
            # outputs are canonical ARES tokens. Thus XP character count is
            # exactly UTF-8 byte count throughout this supported subset.
            b.guard(nonempty(value));b.guard(le(length(value),limit))
            if op=="nonempty-string":next_value=b.temp(value)
            elif op=="enum":
                next_value=b.temp(lit(None))
                for key,target in sorted(st["mapping"].items()):b.when(eq(value,lit(key)),[Stmt("assign",next_value.value,lit(target))])
                b.guard(ne(next_value,lit(None)))
            elif op in ("uint-port","uint-bytes","uint-count"):
                next_value=_unsigned(b,value,65535 if op=="uint-port" else MAX_INT)
            elif op in ("utc-timestamp","syslog-year-timestamp"):next_value=_timestamp(b,value,st)
            else:raise BundleError("xp.chain_unsupported_operation")
            if TYPES[op]=="string":b.guard(nonempty(next_value));b.guard(le(length(next_value),limit))
            # Native timestamp output is serialized as a canonical 20-byte UTC
            # string even though XP holds a DateTime. A 19-byte syslog input
            # may fit while its canonical output does not. Do not apply XP
            # string length to DateTime or skip this native post-step bound.
            elif TYPES[op]=="timestamp":b.guard(le(lit(20),limit))
            value=next_value
        b.set(result,value);b.finish(begin,drop=False)
        if f["required"]:b.when(eq(result,lit(None)),[Stmt("drop")])
        normalized[f["name"]]=result
    return normalized
