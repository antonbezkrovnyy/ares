"""Experimental independent V2 candidate: bounded observerless ASA106023 TCP/UDP.

Designed from train-only shape inspection, not MVP++ rules. No default runtime
vendor dispatch, guessed source timezone, host identity or automatic admission.
The generic F05 component graph consumes the exact entire record.
"""
from __future__ import annotations

from dataclasses import asdict
import hashlib
from uuid import UUID

from .asa106100_fixture import SOURCE, CLASS
from .asa106100_multimodule_fixture import NETWORK, owner_multimodule_rules, owner_module_definitions
from .domains.parser_graph import COMPONENT_FORMAT, GRAPH_FORMAT, CAPTURE_SCHEMA, GraphLimits
from .domains.rules import RuleSet, ref, require, valid_utc_offset

VERSION='1.0.0'
REPORTED='event.reported.syslog'
DECISION='security.firewall.acl-decision'
ROOT='asa.106023.frame'
LIMITS=GraphLimits(max_input_bytes=4096,max_components=32,max_layers=1,max_depth=8,max_items=512,
                   max_value_bytes=65536,max_component_visits=128,max_work=200000,max_trace_rows=128,max_trace_bytes=65536)
# Capture atoms and exact delimiters; no arbitrary regex or grammar from model.
# The timestamp atom uses take-until (colon outside timestamp), not truncation
# or a change to the generic literal-template words codec.
PARTS=(('<','pri','uint'),('>','event_time_local','words4'),(': %ASA-','severity','uint'),
       ('-106023: ','action','letters'),(' ','protocol','letters'),(' src ','src_zone','zone'),
       (':','src_ip','ipv4'),('/','src_port','uint'),(' dst ','dst_zone','zone'),
       (':','dst_ip','ipv4'),('/','dst_port','uint'),(' by access-group "','acl','quoted-token'),
       ('" [','hash1','hex'),(', ','hash2','hex'))
SUFFIX=']'


def _base(id,desc,kind):
    return {'format':COMPONENT_FORMAT,'id':id,'version':VERSION,'description':desc,'kind':kind}


def graph(source=SOURCE):
    components={}
    def add(d):components[d['id']]=d;return d
    literals={}
    for i,separator in enumerate(dict.fromkeys([x[0] for x in PARTS]+[SUFFIX])):
        literals[separator]=add({**_base(f'asa.106023.delimiter-{i:02d}','Exact observed frame delimiter.','literal'),'values':[separator]})
    matchers={'uint':{'kind':'uint'},'words4':{'kind':'words','count':4},'ipv4':{'kind':'ipv4'},'hex':{'kind':'hex'},
              'letters':{'kind':'ascii-class','ranges':[[65,90],[97,122]],'min':1,'max':64},
              'zone':{'kind':'ascii-class','ranges':[[33,57],[59,126]],'min':1,'max':256},
              'quoted-token':{'kind':'ascii-class','ranges':[[33,33],[35,126]],'min':1,'max':256}}
    atoms={name:add({**_base('asa.106023.atom-'+name,'Bounded lexical capture; semantic conversion is separate.','atom'),'matcher':m})
           for name,m in matchers.items()}
    parts=[]
    for i,(before,key,mode) in enumerate(PARTS):
        after=PARTS[i+1][0] if i+1<len(PARTS) else SUFFIX
        parts.extend([{'id':f'literal-{i:02d}','component_ref':ref(literals[before]),'take':{'kind':'literal'}},
                      {'id':key,'component_ref':ref(atoms[mode]),'take':{'kind':'until','delimiter_ref':ref(literals[after])}}])
    parts.append({'id':'literal-end','component_ref':ref(literals[SUFFIX]),'take':{'kind':'literal'}})
    root=add({**_base(ROOT,'Exact observerless ASA106023 port-bearing decision frame.','composite'),
              'expression':{'kind':'sequence','parts':parts}})
    keys=sorted(x[1] for x in PARTS)
    p={'format':GRAPH_FORMAT,'id':'asa.106023.parser','version':VERSION,'source':source,
       'capture_schema':CAPTURE_SCHEMA,'codec':'component-graph','max_bytes':4096,'discriminators':{},
       'captures':[{'name':k,'key':k,'required':True} for k in keys],
       'graph':{'layers':[{'id':'root','source':{'kind':'raw'},'operation':{'kind':'component','component_ref':ref(root)}}],
                'exports':[{'key':k,'layer':'root','pointer':'/'+k} for k in keys],
                'selectors':[],'unmapped':'allow'},'execution_limits':asdict(LIMITS)}
    return p,sorted(components.values(),key=lambda d:d['id'])


def _module(id,description,slots,fields,required):
    return {'format':'ares.taxonomy.module/1.0.0','id':id,'version':VERSION,'description':description,
            'slots':[{'name':k,'type':v,'unit':None} for k,v in sorted(slots.items())],
            'fields':[{'name':k,'slot':k,'required':k in required,'description':v} for k,v in sorted(fields.items())],
            'applicability':{'all_of':[{'slot':k,'op':'present'} for k in sorted(required)]}}


def modules():
    origin=_module(REPORTED,'Source-reported syslog clock and raw metadata; observer explicitly unavailable.',
        {'priority_raw':'string','reported_local_time':'string','severity_raw':'string'},
        {'priority_raw':'Exact priority lexeme.','reported_local_time':'Reported wall-clock time; offset is external context.',
         'severity_raw':'Exact separate source severity lexeme.'}, {'reported_local_time'})
    acl=_module(DECISION,'Firewall decision with source-reported ACL name and opaque evidence tokens; no hit count inferred.',
        {'acl_name':'string','decision':'string','evidence_token_1':'string','evidence_token_2':'string'},
        {'acl_name':'Reported access-group name, not global policy identity.','decision':'Confirmed normalized action.',
         'evidence_token_1':'First opaque evidence token.','evidence_token_2':'Second opaque evidence token.'},
        {'acl_name','decision'})
    network=next(x for x in owner_module_definitions() if x['id']==NETWORK)
    return sorted([origin,network,acl],key=lambda d:d['id'])


BINDINGS={REPORTED:{'priority_raw':'syslog_priority_raw','reported_local_time':'event_time_local','severity_raw':'asa_severity_raw'},
          NETWORK:{'destination_address':'destination_ip','destination_port':'destination_port','destination_zone':'destination_zone',
                   'source_address':'source_ip','source_port':'source_port','source_zone':'source_zone','transport_protocol':'protocol'},
          DECISION:{'acl_name':'acl','decision':'action','evidence_token_1':'hash1','evidence_token_2':'hash2'}}


def candidate_rules(source_offset=None,source=SOURCE,*,include_existing=False):
    require(source_offset is None or valid_utc_offset(source_offset),'fixture.source_offset')
    p,components=graph(source)
    def f(name,capture,operation='nonempty-string',mapping=None):
        return {'name':name,'capture':capture,'operation':operation,'required':True,'unit':None,'mapping':mapping or {}}
    fs=[f('event_time','event_time_local','utc-timestamp' if source_offset is None else 'syslog-year-timestamp',
          None if source_offset is None else {'offset':source_offset}),f('event_time_local','event_time_local'),
        f('syslog_priority_raw','pri'),f('asa_severity_raw','severity'),f('action','action','enum',{'Deny':'deny','Permit':'allow'}),
        f('protocol','protocol','enum',{'tcp':'tcp','udp':'udp'}),f('source_zone','src_zone'),f('source_ip','src_ip'),
        f('source_port','src_port','uint-port'),f('destination_zone','dst_zone'),f('destination_ip','dst_ip'),
        f('destination_port','dst_port','uint-port'),f('acl','acl'),f('hash1','hash1'),f('hash2','hash2')]
    n={'format':'ares.normalization/1.0.0','id':'asa.106023.normalization','version':VERSION,'parser':ref(p),
       'capture_schema':CAPTURE_SCHEMA,'fields':fs}
    definitions=modules()
    t={'format':'ares.taxonomy/1.1.0','id':'asa.106023.taxonomy','version':VERSION,'normalization':ref(n),
       'class_id':CLASS,'class_version':VERSION,'condition':{'field':'action','equals':'deny'},
       'core':{'event_time':'event_time','action':'action','subject':'source_ip','object':'destination_ip'},
       'modules':[{'module_ref':ref(d),'required':True,'bindings':[{'slot':k,'field':v} for k,v in sorted(BINDINGS[d['id']].items())]}
                  for d in definitions]}
    parsers=[p];normalizers=[n];taxonomies=[t]
    if include_existing:
        old=owner_multimodule_rules(source_offset,source=source).to_dict()
        parsers=old['parsers']+parsers;normalizers=old['normalizers']+normalizers;taxonomies=old['taxonomies']+taxonomies
        by_id={m['id']:m for m in definitions}
        for m in old['module_definitions']:
            require(m['id'] not in by_id or by_id[m['id']]==m,'fixture.module_conflict');by_id[m['id']]=m
        definitions=sorted(by_id.values(),key=lambda d:d['id'])
    return RuleSet(parsers,normalizers,taxonomies,module_definitions=definitions,parser_components=components)


def facts(**kw):
    """Independent synthetic owner facts only, documentation networks."""
    return {'pri':'132','event_time_local':'Feb 12 2023 13:00:30','severity':'4','action':'Deny','protocol':'tcp',
            'src_zone':'synthetic-zone','src_ip':'192.0.2.1','src_port':'1234','dst_zone':'synthetic-dst',
            'dst_ip':'198.51.100.2','dst_port':'443','acl':'test-rule','hash1':'0x1234abcd','hash2':'0x0',**kw}


def wire(v):
    return ('<{pri}>{event_time_local}: %ASA-{severity}-106023: {action} {protocol} src {src_zone}:{src_ip}/{src_port} '
            'dst {dst_zone}:{dst_ip}/{dst_port} by access-group "{acl}" [{hash1}, {hash2}]').format(**v)


def captures(v):
    return {k:{'state':'present','path':'graph:root/'+k,'value':value} for k,value in v.items()}


def expected(v,utc):
    """Exact independent synthetic oracle; do not execute or inspect candidate."""
    defs={m['id']:ref(m) for m in modules()}
    out={REPORTED:{'priority_raw':v['pri'],'reported_local_time':v['event_time_local'],'severity_raw':v['severity']},
         NETWORK:{'destination_address':v['dst_ip'],'destination_port':int(v['dst_port']),'destination_zone':v['dst_zone'],
                  'source_address':v['src_ip'],'source_port':int(v['src_port']),'source_zone':v['src_zone'],'transport_protocol':v['protocol']},
         DECISION:{'acl_name':v['acl'],'decision':'deny','evidence_token_1':v['hash1'],'evidence_token_2':v['hash2']}}
    def line(key,op,module=None):
        return {'capture':key,'path':'graph:root/'+key,'operation':op,**({'module_definition':defs[module]} if module else {})}
    core={'class':line('action','enum'),'action':line('action','enum'),'event_time':line('event_time_local','syslog-year-timestamp'),
          'subject':line('src_ip','nonempty-string'),'object':line('dst_ip','nonempty-string')}
    mappings={REPORTED:{'priority_raw':('pri','nonempty-string'),'reported_local_time':('event_time_local','nonempty-string'),'severity_raw':('severity','nonempty-string')},
              NETWORK:{'destination_address':('dst_ip','nonempty-string'),'destination_port':('dst_port','uint-port'),'destination_zone':('dst_zone','nonempty-string'),
                       'source_address':('src_ip','nonempty-string'),'source_port':('src_port','uint-port'),'source_zone':('src_zone','nonempty-string'),'transport_protocol':('protocol','enum')},
              DECISION:{'acl_name':('acl','nonempty-string'),'decision':('action','enum'),'evidence_token_1':('hash1','nonempty-string'),'evidence_token_2':('hash2','nonempty-string')}}
    lineage={'core.'+k:val for k,val in core.items()}
    for module,fields in mappings.items():
        lineage.update({'module/'+module+'/'+k:line(c,o,module) for k,(c,o) in fields.items()})
    return {'outcome':'complete','diagnostics':[],'parser_captures':captures(v),
            'core':{'class':CLASS,'event_time':utc,'action':'deny','subject':v['src_ip'],'object':v['dst_ip']},
            'modules':[{'id':k,'version':VERSION,'definition_ref':defs[k],'fields':out[k]} for k in sorted(out)],'lineage':lineage}


def synthetic_controls(scope,source=SOURCE):
    f=facts();edge=facts(event_time_local='Feb 29 2024 00:00:00',protocol='udp',src_port='0',dst_port='65535',hash2='0x00000000')
    def negative(outcome,diag,v=None):return {'outcome':outcome,'diagnostics':[diag],**({'parser_captures':captures(v)} if v else {})}
    badport=facts(dst_port='65536');baddate=facts(event_time_local='Feb 30 2023 13:00:30');badproto=facts(protocol='sctp');permit=facts(action='Permit')
    # Permit is an explicitly synthetic negative: never a complete accepted
    # 106023 rule. It exercises no-class rather than claiming source support.
    cases=(('tcp','positive',wire(f),expected(f,'2023-02-12T13:00:30Z')),
           ('udp-boundary','boundary',wire(edge),expected(edge,'2024-02-29T00:00:00Z')),
           ('wrong-family','negative',wire(f).replace('-106023:','-106100:'),negative('unknown_format','parser.no_match')),
           ('wrong-ip','negative',wire(facts(src_ip='192.0.002.1')),negative('unknown_format','parser.no_match')),
           ('invalid-port','negative',wire(badport),negative('normalization_error','normalization.destination_port.range',badport)),
           ('invalid-time','negative',wire(baddate),negative('normalization_error','normalization.event_time.invalid',baddate)),
           ('unsupported-protocol','negative',wire(badproto),negative('normalization_error','normalization.protocol.unknown_enum',badproto)),
           ('no-class','negative',wire(permit),negative('taxonomy_error','taxonomy.no_class',permit)))
    return [{'id':'benchmark.asa106023.'+k,'category':cat,'raw':raw,'source':source,'scope':scope,
             'observation_id':str(UUID(bytes=hashlib.sha256(k.encode()).digest()[:16],version=4)),'expected':e}
            for k,cat,raw,e in cases]
