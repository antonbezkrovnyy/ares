"""Export F05 structural schemas and synthetic fixtures. Semantic validation is in RuleSet."""
from __future__ import annotations

import json
from copy import deepcopy
from ares_core.normalization_chain import CHAIN_RULE_FORMAT, catalog_pin
from ares_core.normalization_primitives import OPERATIONS
from pathlib import Path

from ares_core.domains import baseline_rules, baseline_examples, demo_rules, demo_examples

HERE = Path(__file__).resolve().parent
TOKEN = {"type": "string", "pattern": r"^[a-z][a-z0-9_.-]{0,95}$"}
VERSION = {"type": "string", "pattern": r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"}
BOOLEAN = {"type": "boolean"}


def obj(**properties):
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def array(items):
    return {"type": "array", "items": items, "minItems": 1, "maxItems": 32}


def literal(value):
    return {"const": value}


def one(*values):
    return {"enum": list(values)}


def mapping(value):
    return {"type": "object", "additionalProperties": value, "maxProperties": 32}


def reference(name):
    return {"$ref": "#/$defs/" + name}


DEFS = {"rule_ref": obj(id=TOKEN, version=VERSION, digest={"type": "string", "pattern": "^[0-9a-f]{64}$"}),
        "parser": {"oneOf": [
            obj(format=literal("ares.parser/1.0.0"), id=TOKEN, version=VERSION, source=TOKEN,
                capture_schema=VERSION, codec=one("json-object", "ordered-kv"),
                max_bytes={"type": "integer", "minimum": 1, "maximum": 4096},
                discriminators=mapping({"type": "string", "maxLength": 128}),
                captures=array(obj(name=TOKEN, key=TOKEN, required=BOOLEAN))),
            obj(format=literal("ares.parser/1.0.0"), id=TOKEN, version=VERSION, source=TOKEN,
                capture_schema=VERSION, codec=literal("literal-template"),
                max_bytes={"type": "integer", "minimum": 1, "maximum": 4096},
                discriminators={"type": "object", "maxProperties": 0},
                captures=array(obj(name=TOKEN, key=TOKEN, required=literal(True))),
                template=obj(parts=array(obj(literal={"type": "string", "pattern": "^[ -~]*$", "maxLength": 4096},
                    key=TOKEN, mode=one("token", "uint", "ipv4", "hex", "words"),
                    words={"type": "integer", "minimum": 1, "maximum": 32})),
                    suffix={"type": "string", "pattern": "^[ -~]*$", "maxLength": 4096}))
        ]},
        "normalization": obj(format=literal("ares.normalization/1.0.0"), id=TOKEN, version=VERSION,
                             parser=reference("rule_ref"), capture_schema=VERSION,
                             fields=array(obj(name=TOKEN, capture=TOKEN, operation=one("nonempty-string", "utc-timestamp", "syslog-year-timestamp", "uint-bytes", "uint-port", "uint-count", "enum"),
                                              required=BOOLEAN, unit=one(None, "bytes"),
                                              mapping={"anyOf": [mapping(TOKEN), obj(offset={"type": "string", "pattern": r"^[+-][0-9]{2}:[0-9]{2}$"})]} ))),
        "taxonomy": {"oneOf": [
            obj(format=literal("ares.taxonomy/1.0.0"), id=TOKEN, version=VERSION,
                normalization=reference("rule_ref"), class_id=TOKEN, class_version=VERSION,
                condition=obj(field=TOKEN, equals=TOKEN), core=obj(event_time=TOKEN, action=TOKEN, subject=TOKEN, object=TOKEN),
                module=obj(id=TOKEN, version=VERSION, fields=array(obj(name=TOKEN, field=TOKEN, type=one("string", "integer"), unit=one(None, "bytes"), required=BOOLEAN)))),
            obj(format=literal("ares.taxonomy/1.1.0"), id=TOKEN, version=VERSION,
                normalization=reference("rule_ref"), class_id=TOKEN, class_version=VERSION,
                condition=obj(field=TOKEN, equals=TOKEN), core=obj(event_time=TOKEN, action=TOKEN, subject=TOKEN, object=TOKEN),
                modules=array(obj(module_ref=reference("rule_ref"), required=BOOLEAN,
                                  bindings=array(obj(slot=TOKEN, field=TOKEN)))))
        ]},
        "module_definition": obj(format=literal("ares.taxonomy.module/1.0.0"), id=TOKEN, version=VERSION,
            description={"type": "string", "minLength": 1, "maxLength": 512},
            slots=array(obj(name=TOKEN, type=one("string", "integer", "timestamp"), unit=one(None, "bytes"))),
            fields=array(obj(name=TOKEN, slot=TOKEN, required=BOOLEAN,
                             description={"type": "string", "minLength": 1, "maxLength": 512})),
            applicability=obj(all_of={"type": "array", "maxItems": 32, "items": {"oneOf": [
                obj(slot=TOKEN, op=literal("present")),
                obj(slot=TOKEN, op=literal("equals"), value={"anyOf": [
                    {"type": "string", "minLength": 1}, {"type": "integer", "minimum": 0, "maximum": 9007199254740991}]})
            ]}}))}
# Structural only: exact owner limits, graph closure and semantic constraints
# are checked by the native RuleSet and F07 readback.
COUNT={"type":"integer","minimum":1,"maximum":9007199254740991}
ZERO={**COUNT,"minimum":0}
TEXT={"type":"string","minLength":1}
DESC={**TEXT,"maxLength":512}
SCALAR={"type":["string","integer","boolean","null"]}
RANGES={"type":"array","minItems":1,"items":{"type":"array","minItems":2,"maxItems":2,"items":{"type":"integer","minimum":0,"maximum":127}}}
SEQ=lambda item,minimum=1:{"type":"array","minItems":minimum,"items":item}
CHOICE=lambda *arms:{"oneOf":list(arms)}
DEFS["regular_node"]=CHOICE(obj(op=literal("class"),ranges=RANGES),obj(op=literal("literal"),value=TEXT),
    obj(op=one("seq","alt"),items=SEQ(reference("regular_node"))),
    obj(op=literal("repeat"),min=ZERO,max=ZERO,node=reference("regular_node")))
matcher=CHOICE(obj(kind=one("token","uint","ipv4","ipv6","hex","text")),
    obj(kind=literal("words"),count=COUNT),
    obj(kind=literal("ascii-class"),ranges=RANGES,min=ZERO,max=ZERO),
    obj(kind=literal("regular"),expression=reference("regular_node")))
r=reference("rule_ref")
take=CHOICE(obj(kind=one("literal","rest")),obj(kind=literal("until"),delimiter_ref=r),obj(kind=one("bytes","words"),count=COUNT))
expression=CHOICE(obj(kind=literal("sequence"),parts=SEQ(obj(id=TOKEN,component_ref=r,take=take))),
    obj(kind=literal("choice"),alternatives=SEQ(obj(id=TOKEN,component_ref=r))),
    obj(kind=literal("optional"),component_ref=r),obj(kind=literal("repeat"),component_ref=r,separator_ref=r,min=ZERO,max=ZERO))
base=dict(format=literal("ares.parser.component/1.0.0"),id=TOKEN,version=VERSION,description=DESC)
DEFS["parser_component"]=CHOICE(obj(**base,kind=literal("literal"),values=SEQ(TEXT)),
    obj(**base,kind=literal("atom"),matcher=matcher),obj(**base,kind=literal("composite"),expression=expression))
limits=obj(**{key:COUNT for key in ("max_input_bytes","max_components","max_layers","max_depth","max_items","max_value_bytes","max_component_visits","max_work","max_trace_rows","max_trace_bytes")})
source=CHOICE(obj(kind=literal("raw")),obj(kind=literal("layer"),layer=TOKEN,pointer={"type":"string"}))
char={"type":"string","minLength":1,"maxLength":1}
operation=CHOICE(obj(kind=literal("component"),component_ref=r),obj(kind=literal("json"),root=one("object","array")),
    obj(kind=literal("csv"),delimiter=char,quote=char,columns=SEQ(TOKEN)),
    obj(kind=literal("kv"),separator=char,assignment=char,quote={"anyOf":[char,{"type":"null"}]}),obj(kind=literal("cef")))
DEFS["parser"]["oneOf"].append(obj(format=literal("ares.parser/1.1.0"),id=TOKEN,version=VERSION,source=TOKEN,
    capture_schema=literal("1.0.0"),codec=literal("component-graph"),max_bytes={"type":"integer","minimum":1,"maximum":4096},
    discriminators={"type":"object","maxProperties":0},captures=array(obj(name=TOKEN,key=TOKEN,required=BOOLEAN)),execution_limits=limits,
    graph=obj(layers=SEQ(obj(id=TOKEN,source=source,operation=operation)),
        exports=SEQ(obj(key=TOKEN,layer=TOKEN,pointer={"type":"string"})),
        selectors=SEQ(obj(layer=TOKEN,pointer={"type":"string"},value=SCALAR),0),unmapped=literal("allow"))))
# New explicitly versioned form; legacy structural shape is unchanged.
_legacy=DEFS["normalization"]
_chain=deepcopy(_legacy)
_chain["properties"]["format"]=literal(CHAIN_RULE_FORMAT)
uuid={"type":"string","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"}
scope=obj(installation_id=uuid,tenant_id=uuid,environment_id=uuid)
def _asset_pin(kind):
    return obj(scope=scope,domain=literal("normalization"),kind=literal(kind),id=TOKEN,version=VERSION,
               digest={"type":"string","pattern":"^[0-9a-f]{64}$"})
bounds={"type":"integer","minimum":1,"maximum":32}
_chain["properties"].update(chain_policy=obj(max_steps=bounds,max_total_steps=bounds,
                         max_intermediate_utf8_bytes={"type":"integer","minimum":1,"maximum":4096}),
                            primitive_catalog=literal(catalog_pin()))
_chain["required"].extend(["chain_policy","primitive_catalog"])
field=_chain["properties"]["fields"]["items"]
field["properties"]["steps"]=array(obj(transform=_asset_pin("component"),dictionary={"anyOf":[_asset_pin("dictionary"),{"type":"null"}]},
                          operation=one(*OPERATIONS),mapping=deepcopy(field["properties"]["mapping"])))
field["required"].append("steps")
DEFS["normalization"]={"oneOf":[_legacy,_chain]}
SCHEMA = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "urn:ares:f05:rules:1.0.0",
          "$comment": "Structural subset only. RuleSet additionally validates constraints, exact dependency refs, uniqueness, bounds and semantic type compatibility.",
          "$defs": DEFS, "oneOf": [
              obj(parsers=array(reference("parser")), normalizers=array(reference("normalization")),
                  taxonomies=array({"allOf": [reference("taxonomy"), {"properties": {"format": literal("ares.taxonomy/1.0.0")}}]})),
              obj(parsers=array(reference("parser")), normalizers=array(reference("normalization")),
                  taxonomies=array(reference("taxonomy")), module_definitions=array(reference("module_definition")))
          ]}
for arm in list(SCHEMA["oneOf"]):
    SCHEMA["oneOf"].append(obj(**arm["properties"], parser_components=SEQ(reference("parser_component"),0)))



def export():
    fixtures = HERE / "fixtures"
    fixtures.mkdir(exist_ok=True)
    for path, data in ((HERE / "rules.schema.json", SCHEMA), (fixtures / "baseline-rules.json", baseline_rules().to_dict()),
                       (fixtures / "baseline-examples.json", baseline_examples()), (fixtures / "json-rules.json", demo_rules().to_dict()),
                       (fixtures / "json-examples.json", demo_examples())):
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    export()
