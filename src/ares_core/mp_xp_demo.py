"""Independent owner-authored synthetic ASA-shaped XP controls, no raw corpus."""
from uuid import uuid4
from .asa106100_fixture import SOURCE,owner_rules,declared_expected
from .domains import ref,demo_scope
from .contracts import digest_bytes
from .mp_xp_export import MAPPING_FORMAT,PRODUCT_VERSION

def fixture_facts(**overrides):
    return {"pri":"132","event_time_local":"Feb 12 2023 13:00:30","host":"192.0.2.200","severity":"4",
            "acl":"fixture-acl","action":"denied","protocol":"tcp","src_zone":"outside","src_ip":"192.0.2.1",
            "src_port":"14015","dst_zone":"dmz","dst_ip":"198.51.100.2","dst_port":"22",
            "hit_count":"1","hit_status":"first hit","hash1":"0x1234abcd","hash2":"0x0",**overrides}
def fixture_raw(f):
    return ("<{pri}>{event_time_local} {host} : %ASA-{severity}-106100: access-list {acl} {action} {protocol} "
            "{src_zone}/{src_ip}({src_port}) -> {dst_zone}/{dst_ip}({dst_port}) hit-cnt {hit_count} {hit_status} "
            "[{hash1}, {hash2}]").format(**f)
def fixture_mapping(rules):
    p,n=rules.to_dict()["parsers"][0],rules.to_dict()["normalizers"][0]
    def const(t,v):return {"target":t,"kind":"constant","value":v,"required":True}
    def norm(t,f,required=True):return {"target":t,"kind":"normalized","field":f,"required":required}
    fields=[norm("time","event_time"),const("event_src.title","asa"),const("event_src.vendor","cisco"),
       norm("action","action"),const("object","connection"),{"target":"status","required":True,"kind":"lookup","field":"action",
       "mapping":{"deny":"failure","allow":"success"}},const("event_src.category","Firewall"),const("importance","low"),
       const("id","ARES_Cisco_ASA_syslog_106100"),norm("src.ip","source_ip"),norm("dst.ip","destination_ip"),
       norm("src.port","source_port"),norm("dst.port","destination_port"),norm("datafield1","acl",False),
       norm("datafield2","source_zone",False),norm("datafield3","hit_status",False),norm("datafield4","event_time_local",False)]
    return {"format":MAPPING_FORMAT,"product_version":PRODUCT_VERSION,"source_id":SOURCE,"parser":ref(p),"normalization":ref(n),"fields":sorted(fields,key=lambda x:x["target"])}
def fixture_suite():
    rules=owner_rules("+05:30");scope=demo_scope();mapping=fixture_mapping(rules)
    p,n=map(ref,(rules.to_dict()["parsers"][0],rules.to_dict()["normalizers"][0]));examples=[];stages=[];targets=[]
    def put(name,category,f,*,utc=None,stage_failure=None,raw=None):
        body=fixture_raw(f) if raw is None else raw;sha=digest_bytes(body.encode())
        if stage_failure:
            outcome,diag=stage_failure;norm=outcome=="normalization_error"
            stage={"outcome":outcome,"diagnostics":[diag],"parser":p if norm else None,"normalization":n if norm else None,"fields":None}
            full={"outcome":outcome,"diagnostics":[diag]};target=None;sc=category
        else:
            action={"denied":"deny","permitted":"allow"}[f["action"]]
            specs=(("event_time","event_time_local","syslog-year-timestamp","timestamp",utc),
                ("event_time_local","event_time_local","nonempty-string","string",f["event_time_local"]),
                ("syslog_priority_raw","pri","nonempty-string","string",f["pri"]),
                ("asa_severity_raw","severity","nonempty-string","string",f["severity"]),
                ("device_host","host","nonempty-string","string",f["host"]),("acl","acl","nonempty-string","string",f["acl"]),
                ("action","action","enum","string",action),("protocol","protocol","enum","string","tcp"),
                ("source_zone","src_zone","nonempty-string","string",f["src_zone"]),("source_ip","src_ip","nonempty-string","string",f["src_ip"]),
                ("source_port","src_port","uint-port","integer",int(f["src_port"])),
                ("destination_zone","dst_zone","nonempty-string","string",f["dst_zone"]),
                ("destination_ip","dst_ip","nonempty-string","string",f["dst_ip"]),
                ("destination_port","dst_port","uint-port","integer",int(f["dst_port"])),
                ("hit_count","hit_count","uint-count","integer",int(f["hit_count"])),
                ("hit_status","hit_status","nonempty-string","string",f["hit_status"]),
                ("hash1","hash1","nonempty-string","string",f["hash1"]),("hash2","hash2","nonempty-string","string",f["hash2"]))
            stage={"outcome":"normalized","diagnostics":[],"parser":p,"normalization":n,
                   "fields":{name:{"value":v,"type":typ,"unit":None,"capture":capture,"path":"template:"+capture,"operation":op} for name,capture,op,typ,v in specs}}
            full=declared_expected(f,utc) if action=="deny" else {"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"]}
            sc="boundary" if category=="negative" else category
            target={"time":utc,"event_src.title":"asa","event_src.vendor":"cisco","action":action,"object":"connection",
                "status":"failure" if action=="deny" else "success","event_src.category":"Firewall","importance":"low",
                "id":"ARES_Cisco_ASA_syslog_106100","src.ip":f["src_ip"],"dst.ip":f["dst_ip"],"src.port":int(f["src_port"]),"dst.port":int(f["dst_port"]),
                "datafield1":f["acl"],"datafield2":f["src_zone"],"datafield3":f["hit_status"],"datafield4":f["event_time_local"]}
        examples.append({"id":name,"category":category,"raw":body,"source":SOURCE,"scope":scope,"observation_id":str(uuid4()),"expected":full})
        stages.append({"id":name,"raw_sha256":sha,"category":sc,"expected":stage});targets.append({"id":name,"raw_sha256":sha,"expected":target})
    base=fixture_facts()
    put("known","positive",base,utc="2023-02-12T07:30:30Z")
    put("limits","boundary",fixture_facts(event_time_local="Feb  9 2024 00:00:00",host="fw01-P/Internet",
        src_ip="203.0.113.3",src_port="65535",dst_port="0",hit_count="9007199254740991",hash2="0x00000000",hit_status="first   hit"),utc="2024-02-08T18:30:00Z")
    put("leap","boundary",fixture_facts(event_time_local="Feb 29 2024 00:10:00"),utc="2024-02-28T18:40:00Z")
    put("other-class","negative",fixture_facts(action="permitted"),utc="2023-02-12T07:30:30Z")
    failure=("unknown_format","parser.no_match")
    put("other-message","negative",base,stage_failure=failure,raw=fixture_raw(base).replace("-106100:","-106023:"))
    put("extra-suffix","negative",base,stage_failure=failure,raw=fixture_raw(base)+" ")
    put("leading-space","negative",base,stage_failure=failure,raw=" "+fixture_raw(base))
    put("bad-ip","negative",fixture_facts(src_ip="192.00.2.1"),stage_failure=failure)
    put("bad-hex","negative",fixture_facts(hash1="0xZZ"),stage_failure=failure)
    put("numeric-prefix","negative",fixture_facts(src_port="14015x"),stage_failure=failure)
    put("non-ascii","negative",fixture_facts(host="fíxture"),stage_failure=failure)
    put("bad-port","negative",fixture_facts(src_port="65536"),stage_failure=("normalization_error","normalization.source_port.range"))
    put("leading-zero","negative",fixture_facts(src_port="001"),stage_failure=("normalization_error","normalization.source_port.invalid"))
    put("overflow","negative",fixture_facts(hit_count="9007199254740992"),stage_failure=("normalization_error","normalization.hit_count.range"))
    put("bad-leap","negative",fixture_facts(event_time_local="Feb 29 2023 13:00:30"),stage_failure=("normalization_error","normalization.event_time.invalid"))
    put("bad-second","negative",fixture_facts(event_time_local="Feb 12 2023 13:00:60"),stage_failure=("normalization_error","normalization.event_time.invalid"))
    put("unknown-protocol","negative",fixture_facts(protocol="sctp"),stage_failure=("normalization_error","normalization.protocol.unknown_enum"))
    return rules,scope,examples,stages,mapping,targets
