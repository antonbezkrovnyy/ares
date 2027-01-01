"""Explicit owner-authored V2.1 fixture, separate from the frozen legacy ASA mapping.

No vendor branch executes these semantics. The independent definitions are generic
semantic groups; source-specific bindings reference the existing typed V2 profile.
The caller, not this fixture, owns approval, timezone context and admission.
"""
from __future__ import annotations

from copy import deepcopy

from .asa106100_fixture import SOURCE, CLASS, MODULE as LEGACY_MODULE, owner_rules, declared_captures
from .domains.rules import RuleSet, ref, require
from .domains.pipeline import evaluate, parse, normalize

ORIGIN = "event.origin.syslog"
NETWORK = "network.transport-flow"
ACL = "security.firewall.acl-hit"
TAXONOMY_VERSION = "1.1.0"
MODULE_VERSION = "1.0.0"


def _definition(id, description, slots, fields, predicates):
    return {"format":"ares.taxonomy.module/1.0.0", "id":id, "version":MODULE_VERSION,
            "description":description,
            "slots":[{"name":name,"type":typ,"unit":None} for name,typ in sorted(slots.items())],
            "fields":[{"name":name,"slot":name,"required":required,"description":meaning}
                      for name,(required,meaning) in sorted(fields.items())],
            "applicability":{"all_of":[{"slot":name,"op":"present"} for name in sorted(predicates)]}}


def owner_module_definitions():
    """Independent meanings; no ASA field names, source IDs, or parser-specific rule bodies."""
    origin=_definition(ORIGIN,"Origin of a syslog observation, retaining reported local time and explicit raw source metadata without time-zone or severity inference.",
        {"observer":"string","priority_raw":"string","reported_local_time":"string","severity_raw":"string"},
        {"observer":(True,"Observer identifier as reported by the source."),
         "priority_raw":(False,"Exact reported syslog priority text; no facility or severity bit interpretation."),
         "reported_local_time":(True,"Source-reported local clock text; it does not establish UTC or an offset."),
         "severity_raw":(False,"Explicit separate source severity lexeme; no cross-vendor severity inference.")},
        ("observer","reported_local_time"))
    network=_definition(NETWORK,"Transport endpoint observation with source and destination network addresses, numeric ports, protocol and optional source-reported zones.",
        {"destination_address":"string","destination_port":"integer","destination_zone":"string",
         "source_address":"string","source_port":"integer","source_zone":"string","transport_protocol":"string"},
        {"destination_address":(True,"Validated destination network address."),
         "destination_port":(True,"Validated destination transport port; dimensionless integer."),
         "destination_zone":(False,"Destination zone label as reported; not a global network identity."),
         "source_address":(True,"Validated source network address."),
         "source_port":(True,"Validated source transport port; dimensionless integer."),
         "source_zone":(False,"Source zone label as reported; not a global network identity."),
         "transport_protocol":(True,"Confirmed transport protocol.")},
        ("destination_address","destination_port","source_address","source_port","transport_protocol"))
    acl=_definition(ACL,"Observed firewall ACL decision with reported hit information and optional opaque source evidence, without inferring rule identity or hash meaning.",
        {"acl_name":"string","decision":"string","evidence_token_1":"string","evidence_token_2":"string","hit_count":"integer","hit_status":"string"},
        {"acl_name":(True,"Source-reported ACL identifier, not a universal policy identity."),
         "evidence_token_1":(False,"First opaque source evidence lexeme; semantics are not inferred."),
         "evidence_token_2":(False,"Second opaque source evidence lexeme; semantics are not inferred."),
         "hit_count":(False,"Explicit reported hit counter; not elapsed rate or deduplicated events."),
         "hit_status":(False,"Reported hit-status text without additional inference.")},
        ("acl_name","decision"))
    return [origin,network,acl]


# Native source binding only. The definitions above are reusable with different
# exact Normalization profiles, field names and source observations.
_BINDINGS={
    ORIGIN:{"observer":"device_host","priority_raw":"syslog_priority_raw","reported_local_time":"event_time_local","severity_raw":"asa_severity_raw"},
    NETWORK:{"destination_address":"destination_ip","destination_port":"destination_port","destination_zone":"destination_zone",
             "source_address":"source_ip","source_port":"source_port","source_zone":"source_zone","transport_protocol":"protocol"},
    ACL:{"acl_name":"acl","decision":"action","evidence_token_1":"hash1","evidence_token_2":"hash2","hit_count":"hit_count","hit_status":"hit_status"},
}


def owner_multimodule_rules(source_offset=None, *, source=SOURCE):
    """New exact taxonomy version with identical parser/normalization; never mutate old rules."""
    old=owner_rules(source_offset,source=source).to_dict()
    definitions=owner_module_definitions()
    t=deepcopy(old["taxonomies"][0]);t.pop("module")
    t.update(format="ares.taxonomy/1.1.0",version=TAXONOMY_VERSION,
             modules=[{"module_ref":ref(d),"required":True,
                       "bindings":[{"slot":k,"field":v} for k,v in sorted(_BINDINGS[d["id"]].items())]}
                      for d in definitions])
    return RuleSet(old["parsers"],old["normalizers"],[t],module_definitions=definitions)


def inspect_multimodule(raw,scope,observation_id,*,source_offset=None,source=SOURCE):
    rules=owner_multimodule_rules(source_offset,source=source)
    parsed=parse(rules,raw,source)
    return {"source_offset":source_offset,"parser":parsed,"normalization":normalize(rules,parsed),
            "complete":evaluate(rules,raw,scope,source,observation_id)}


def declared_multimodule_expected(facts, utc):
    """Independent oracle from predeclared source facts and exact supplied UTC assumption.

    This does not parse, normalize, invoke a candidate or derive expected paths
    from the candidate mapping. Module-definition identity is the owner's exact
    independently authored definition, not a guessed registry release identity.
    """
    declared_captures(facts)  # exact independently declared capture names
    require(facts["action"]=="denied" and facts["protocol"]=="tcp","fixture.declared_facts")
    refs={m["id"]:ref(m) for m in owner_module_definitions()}
    rows=[
        {"id":ORIGIN,"version":MODULE_VERSION,"definition_ref":refs[ORIGIN],"fields":{
            "observer":facts["host"],"priority_raw":facts["pri"],"reported_local_time":facts["event_time_local"],"severity_raw":facts["severity"]}},
        {"id":NETWORK,"version":MODULE_VERSION,"definition_ref":refs[NETWORK],"fields":{
            "destination_address":facts["dst_ip"],"destination_port":int(facts["dst_port"]),"destination_zone":facts["dst_zone"],
            "source_address":facts["src_ip"],"source_port":int(facts["src_port"]),"source_zone":facts["src_zone"],"transport_protocol":facts["protocol"]}},
        {"id":ACL,"version":MODULE_VERSION,"definition_ref":refs[ACL],"fields":{
            "acl_name":facts["acl"],"evidence_token_1":facts["hash1"],"evidence_token_2":facts["hash2"],
            "hit_count":int(facts["hit_count"]),"hit_status":facts["hit_status"]}},
    ]
    def origin(capture,operation="nonempty-string",definition=None):
        value={"capture":capture,"path":"template:"+capture,"operation":operation}
        if definition is not None:value["module_definition"]=refs[definition]
        return value
    lineage={
        "core.action":origin("action","enum"),"core.class":origin("action","enum"),
        "core.event_time":origin("event_time_local","syslog-year-timestamp"),
        "core.subject":origin("src_ip"),"core.object":origin("dst_ip"),
        "module/"+ORIGIN+"/observer":origin("host",definition=ORIGIN),
        "module/"+ORIGIN+"/priority_raw":origin("pri",definition=ORIGIN),
        "module/"+ORIGIN+"/reported_local_time":origin("event_time_local",definition=ORIGIN),
        "module/"+ORIGIN+"/severity_raw":origin("severity",definition=ORIGIN),
        "module/"+NETWORK+"/destination_address":origin("dst_ip",definition=NETWORK),
        "module/"+NETWORK+"/destination_port":origin("dst_port","uint-port",NETWORK),
        "module/"+NETWORK+"/destination_zone":origin("dst_zone",definition=NETWORK),
        "module/"+NETWORK+"/source_address":origin("src_ip",definition=NETWORK),
        "module/"+NETWORK+"/source_port":origin("src_port","uint-port",NETWORK),
        "module/"+NETWORK+"/source_zone":origin("src_zone",definition=NETWORK),
        "module/"+NETWORK+"/transport_protocol":origin("protocol","enum",NETWORK),
        "module/"+ACL+"/acl_name":origin("acl",definition=ACL),
        "module/"+ACL+"/evidence_token_1":origin("hash1",definition=ACL),
        "module/"+ACL+"/evidence_token_2":origin("hash2",definition=ACL),
        "module/"+ACL+"/hit_count":origin("hit_count","uint-count",ACL),
        "module/"+ACL+"/hit_status":origin("hit_status",definition=ACL),
    }
    return {"outcome":"complete","diagnostics":[],
            "core":{"class":CLASS,"event_time":utc,"action":"deny","subject":facts["src_ip"],"object":facts["dst_ip"]},
            "modules":rows,"lineage":lineage}


# Declared, lossless semantic crosswalk between the old and the new local owner
# fixtures. It is an experimental migration proof, not permission to replace
# admitted frozen controls or to rewrite old event history.
LEGACY_CROSSWALK={
    "event_time_local":(ORIGIN,"reported_local_time"),"syslog_priority_raw":(ORIGIN,"priority_raw"),
    "asa_severity_raw":(ORIGIN,"severity_raw"),"device_host":(ORIGIN,"observer"),
    "protocol":(NETWORK,"transport_protocol"),"source_zone":(NETWORK,"source_zone"),
    "source_ip":(NETWORK,"source_address"),"source_port":(NETWORK,"source_port"),
    "destination_zone":(NETWORK,"destination_zone"),"destination_ip":(NETWORK,"destination_address"),
    "destination_port":(NETWORK,"destination_port"),"acl":(ACL,"acl_name"),
    "hit_count":(ACL,"hit_count"),"hit_status":(ACL,"hit_status"),
    "hash1":(ACL,"evidence_token_1"),"hash2":(ACL,"evidence_token_2"),
}


def prove_legacy_equivalence(legacy_event,new_event):
    """Compare exact typed values and upstream provenance, without changing either event."""
    require(legacy_event["schema_version"]=="1.0.0" and new_event["schema_version"]=="1.1.0","fixture.event_version")
    for k in ("scope","source","observation_id","parser","normalization","capture_schema","core","class_version"):
        require(legacy_event[k]==new_event[k],"fixture.crosswalk_identity")
    require(legacy_event["taxonomy"]["id"]==new_event["taxonomy"]["id"] and legacy_event["taxonomy"]!=new_event["taxonomy"],"fixture.taxonomy_version")
    require(len(legacy_event["modules"])==1 and legacy_event["modules"][0]["id"]==LEGACY_MODULE,"fixture.legacy_module")
    old=legacy_event["modules"][0]["fields"]
    defs={d["id"]:ref(d) for d in owner_module_definitions()}
    modules={m["id"]:m for m in new_event["modules"]}
    require([m["id"] for m in new_event["modules"]]==sorted(defs) and all(modules[k]["definition_ref"]==v for k,v in defs.items()),"fixture.definition_ref")
    require(set(old)==set(LEGACY_CROSSWALK) and set(LEGACY_CROSSWALK.values())=={(id,f) for id,m in modules.items() for f in m["fields"]},"fixture.crosswalk_coverage")
    origins=("parser","normalization","capture","path","operation")
    for key in legacy_event["core"]:
        a,b=legacy_event["lineage"]["core."+key],new_event["lineage"]["core."+key]
        require(all(a[k]==b[k] for k in origins),"fixture.core_lineage")
        require(a["taxonomy"]==legacy_event["taxonomy"] and b["taxonomy"]==new_event["taxonomy"],"fixture.taxonomy_lineage")
    for old_key,(module,field) in LEGACY_CROSSWALK.items():
        value=modules[module]["fields"][field]
        require(type(old[old_key]) is type(value) and old[old_key]==value,"fixture.crosswalk_value")
        a=legacy_event["lineage"]["module."+old_key]
        b=new_event["lineage"]["module/"+module+"/"+field]
        require(all(a[k]==b[k] for k in origins) and b["module_definition"]==defs[module],"fixture.crosswalk_lineage")
        require(a["taxonomy"]==legacy_event["taxonomy"] and b["taxonomy"]==new_event["taxonomy"],"fixture.taxonomy_lineage")
    return {"matched_core_fields":len(legacy_event["core"]),"matched_legacy_module_fields":len(old),
            "new_module_count":len(modules),"same_upstream_lineage":True,"old_event_mutated":False}
