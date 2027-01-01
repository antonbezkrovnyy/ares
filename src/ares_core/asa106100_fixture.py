"""Explicit owner-authored ASA 106100 fixture for the generic F05 ports.

Not a vendor dispatch branch, default installed rule, external model fallback,
or import of MVP++ rules. The caller freezes independent examples and admits a
native bundle separately. This narrow fixture handles the observed IPv4/TCP
ACL-log shape only; missing source timezone does not become UTC.
"""
from __future__ import annotations

from .domains.rules import RuleSet, TYPES, ref, valid_utc_offset, require
from .domains.pipeline import parse, normalize, evaluate

SOURCE = "cisco.asa.fixture"
CLASS = "network.acl.denied"
MODULE = "network.acl"
VERSION = "1.0.0"

# Fixed literal framing and constrained capture modes; all matching/execution
# is provided by the generic bounded literal-template codec, not this module.
_PARTS = (
    ("<", "pri", "uint", 1),
    (">", "event_time_local", "words", 4),
    (" ", "host", "token", 1),
    (" : %ASA-", "severity", "uint", 1),
    ("-106100: access-list ", "acl", "token", 1),
    (" ", "action", "token", 1),
    (" ", "protocol", "token", 1),
    (" ", "src_zone", "token", 1),
    ("/", "src_ip", "ipv4", 1),
    ("(", "src_port", "uint", 1),
    (") -> ", "dst_zone", "token", 1),
    ("/", "dst_ip", "ipv4", 1),
    ("(", "dst_port", "uint", 1),
    (") hit-cnt ", "hit_count", "uint", 1),
    (" ", "hit_status", "words", 2),
    (" [", "hash1", "hex", 1),
    (", ", "hash2", "hex", 1),
)
_CAPTURE_KEYS = tuple(part[1] for part in _PARTS)


def owner_rules(source_offset=None, *, source=SOURCE):
    """Return a detached rule set. Offset is a separately attested fixed policy.

    None deliberately makes utc-timestamp demand a capture with explicit
    offset. Actual local timestamp cannot satisfy it, so no event is complete.
    This rule set cannot be admitted as a successful full bundle without
    separately approved positive/boundary/negative controls.
    """
    require(source_offset is None or valid_utc_offset(source_offset), "fixture.source_offset")
    p = {"format":"ares.parser/1.0.0","id":"asa.106100.parser","version":VERSION,
         "source":source,"capture_schema":VERSION,"codec":"literal-template","max_bytes":4096,
         "discriminators":{},"captures":[{"name":k,"key":k,"required":True} for k in _CAPTURE_KEYS],
         "template":{"parts":[{"literal":prefix,"key":key,"mode":mode,"words":words}
                              for prefix,key,mode,words in _PARTS],"suffix":"]"}}
    def field(name,capture,operation="nonempty-string",mapping=None):
        return {"name":name,"capture":capture,"operation":operation,"required":True,
                "unit":None,"mapping":{} if mapping is None else mapping}
    # Local timestamp retained as a string with its own lineage. Priority,
    # severity and hashes similarly preserve literal values instead of inventing
    # facility, bitfield or other semantics absent from this fixture contract.
    fields=[
        field("event_time","event_time_local",
              "utc-timestamp" if source_offset is None else "syslog-year-timestamp",
              None if source_offset is None else {"offset":source_offset}),
        field("event_time_local","event_time_local"),
        field("syslog_priority_raw","pri"),
        field("asa_severity_raw","severity"),
        field("device_host","host"),
        field("acl","acl"),
        field("action","action","enum",{"denied":"deny","permitted":"allow"}),
        field("protocol","protocol","enum",{"tcp":"tcp"}),  # observed fixture subset only
        field("source_zone","src_zone"),
        field("source_ip","src_ip"),
        field("source_port","src_port","uint-port"),
        field("destination_zone","dst_zone"),
        field("destination_ip","dst_ip"),
        field("destination_port","dst_port","uint-port"),
        field("hit_count","hit_count","uint-count"),
        field("hit_status","hit_status"),
        field("hash1","hash1"),field("hash2","hash2"),
    ]
    n={"format":"ares.normalization/1.0.0","id":"asa.106100.normalization","version":VERSION,
       "parser":ref(p),"capture_schema":VERSION,"fields":fields}
    core={"event_time":"event_time","action":"action","subject":"source_ip","object":"destination_ip"}
    module_fields=[{"name":f["name"],"field":f["name"],"type":TYPES[f["operation"]],
                    "unit":f["unit"],"required":True} for f in fields if f["name"] not in {"event_time","action"}]
    t={"format":"ares.taxonomy/1.0.0","id":"asa.106100.taxonomy","version":VERSION,
       "normalization":ref(n),"class_id":CLASS,"class_version":VERSION,
       "condition":{"field":"action","equals":"deny"},"core":core,
       "module":{"id":MODULE,"version":VERSION,"fields":module_fields}}
    return RuleSet([p],[n],[t])


def inspect_reference(raw, scope, observation_id, *, source_offset=None, source=SOURCE):
    """Owner-local stage inspection, not bundle admission or model output."""
    rules=owner_rules(source_offset,source=source)
    p=parse(rules,raw,source)
    n=normalize(rules,p)
    return {"source_offset":source_offset,"parser":p,"normalization":n,
            "complete":evaluate(rules,raw,scope,source,observation_id)}


def declared_expected(facts, utc):
    """Build an oracle from independently declared facts, NOT a parse/run result.

    Test/owner fixture author supplies every source lexeme and exact expected
    UTC timestamp. No inference of time context or candidate evaluation here.
    """
    require(type(facts) is dict and set(facts)==set(_CAPTURE_KEYS) and facts["action"]=="denied"
            and facts["protocol"]=="tcp","fixture.declared_facts")
    return {"outcome":"complete","diagnostics":[],
            "core":{"class":CLASS,"event_time":utc,"action":"deny","subject":facts["src_ip"],"object":facts["dst_ip"]},
            "modules":[{"id":MODULE,"version":VERSION,"fields":{
                "event_time_local":facts["event_time_local"],"syslog_priority_raw":facts["pri"],
                "asa_severity_raw":facts["severity"],"device_host":facts["host"],"acl":facts["acl"],
                "protocol":facts["protocol"],"source_zone":facts["src_zone"],"source_ip":facts["src_ip"],
                "source_port":int(facts["src_port"]),"destination_zone":facts["dst_zone"],
                "destination_ip":facts["dst_ip"],"destination_port":int(facts["dst_port"]),
                "hit_count":int(facts["hit_count"]),"hit_status":facts["hit_status"],
                "hash1":facts["hash1"],"hash2":facts["hash2"]}}]}


def declared_captures(facts):
    require(type(facts) is dict and set(facts)==set(_CAPTURE_KEYS),"fixture.declared_facts")
    return {k:{"state":"present","path":"template:"+k,"value":v} for k,v in facts.items()}
