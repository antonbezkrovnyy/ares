"""Owner-local fresh Cisco parser study baseline and explicit NeuralDeep route.

No network, corpus transfer, training dispatch or parser-overlay activation.
Projection and independently reviewed controls are separate local inputs.
"""
from __future__ import annotations
import argparse,getpass,os,re,time
from dataclasses import asdict,replace
from pathlib import Path
from uuid import uuid4
from .contracts import canonical_json,content_digest,digest_bytes,load_json,MAX_WIRE_BYTES
from .runtime_stand import RuntimeStand,_DEFAULT,_private_dir
from .corpus_benchmark import SOURCE,synthetic_controls
from .asa106100_multimodule_fixture import owner_multimodule_rules
from .cisco_teaching_projection import FORMAT as PROJECTED,_private_read
from .cisco_independent_teaching import FORMAT as INDEPENDENT,FAMILIES
from .stand_parser_round import ParserRound
from .stand_parser_round_cli import _write_private,_installed,ENDPOINT,MODEL
from .stand_parser_round_https import _gate,_denied,_provider_quota
from .provider_egress_gate import FORMAT as EGRESS
from .provider_https_transport import FORMAT as HTTPS,approve_https,_key
from .experiment_admission import CONFIRMED_CHAT_PLAN
from .stand_learning import need

FORMAT='ares.local.cisco-study.campaign/1.0.0'
BUDGET={'model_calls':120,'tool_calls':240,'deadline_seconds':3600,'timeout_seconds':900,'max_input_tokens':121616,'max_output_tokens':16384}
RETENTION=BUDGET['deadline_seconds']+BUDGET['timeout_seconds']

def uid():return str(uuid4())
def wire(v):
    body=canonical_json(v);return body,digest_bytes(body)
def _write(path,value):_write_private(path,canonical_json(value))
def _read(path):return load_json(_private_read(path,2*1024*1024))

def initialize(study,runtime,*,authorize):
    need(authorize is True,'cisco_bootstrap_approval');study=_private_dir(Path(study).absolute())
    with RuntimeStand.create(study/'stand',SOURCE,policy=replace(_DEFAULT,ttl_seconds=RETENTION),runtime_binary=runtime) as s:
        pin=s.admit_native(owner_multimodule_rules('+00:00'),synthetic_controls(s.scope));s.activate_native(pin['bundle_id'],None,uid());rounds=ParserRound(s)
        need(s.active_pin()==pin and rounds.active_parser_pin()['baseline_pin']==pin,'cisco_bootstrap_native')
        return {'state':'initialized','source':SOURCE,'synthetic_baseline_only':True,'retention_seconds':s.policy.ttl_seconds,'runtime_sha256':s.runtime_sha256,'native_controls':len(synthetic_controls(s.scope)),'external_model_calls':0}

def _families(study,projected,independent):
    need(type(projected) is list and type(independent) is list and projected+independent and len(set(projected+independent))==len(projected+independent),'cisco_bootstrap_families')
    docs=[]
    for names,folder,fmt,classification in ((projected,'projection',PROJECTED,'generated_synthetic_fixture_candidates'),(independent,'independent',INDEPENDENT,'independently_authored_synthetic_fixture_candidates')):
        if not names:continue
        root=_private_dir(study/folder);body=_private_read(root/'manifest.json',2*1024*1024);m=load_json(body)
        need(m['format']==fmt and m['classification']==classification and m['owner_egress_approval'] is False and all(type(n) is str and re.fullmatch('[a-z0-9-]+',n) and n in m['files'] for n in names),'cisco_bootstrap_manifest')
        controls_sha=None
        if folder=='independent':need(all(n in FAMILIES for n in names),'cisco_bootstrap_independent')
        else:
            controls_raw=_private_read(study/'owner-controls.json',2*1024*1024);controls=load_json(controls_raw);controls_sha=digest_bytes(controls_raw);need(controls['format']=='ares.local.cisco-owner-parser-controls/1' and controls['projection_sha256']==digest_bytes(body) and all(n in controls['families'] for n in names),'cisco_bootstrap_controls')
        for n in names:
            entry=m['files'][n]
            for k,e in ((('training',entry),) if folder=='projection' else entry.items()):
                expected=n+'.log' if folder=='projection' else n+{'training':'.training.log','validation':'.validation.json','blind':'.blind.json','contract':'.contract.json'}[k]
                need(e['file']==expected and digest_bytes(_private_read(root/expected,16*1024*1024))==e['sha256'],'cisco_bootstrap_material')
            docs.append({'family':n,'material':folder,'manifest_sha256':digest_bytes(body),'owner_controls_sha256':controls_sha})
    return docs

def _route_documents(rounds,cases,seconds):
    need(type(seconds) is int and seconds>BUDGET['timeout_seconds']+5,'cisco_bootstrap_deadline')
    count=len(cases)*BUDGET['model_calls'];cost={'currency':'USD','amount':'0'};expires=(int(time.time())+seconds)*1000
    e={'format':EGRESS,**rounds.identity,'account_id':uid(),'endpoint':ENDPOINT,'model':MODEL,'payer':'customer','route_kind':'customer_provider','classification':'synthetic_fixture','secret_version':uid(),'expires_at_ms':expires,'plan':asdict(CONFIRMED_CHAT_PLAN),'max_handoffs':count,'max_input_total':count*BUDGET['max_input_tokens'],'max_output_total':count*BUDGET['max_output_tokens'],'max_cost':cost,'max_call_cost':cost,'input_rate':'0','output_rate':'0','included_plan_authorized':True}
    h={**{k:e[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':HTTPS,'policy_digest':content_digest(e),'streaming':True,'temperature':0,'completion_token_field':'max_tokens','timeout_seconds':BUDGET['timeout_seconds'],'max_response_wire_bytes':MAX_WIRE_BYTES,'max_key_bytes':4096,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
    c={'format':FORMAT,**rounds.identity,'cases':cases,'case_budget':BUDGET,'campaign_seconds':seconds,'egress_sha256':wire(e)[1],'https_sha256':wire(h)[1],'shared_quota':_provider_quota(e),'expires_at_ms':expires}
    return c,e,h

def draft_route(study,runtime,projected,independent,seconds):
    study=_private_dir(Path(study).absolute());cases=_families(study,projected,independent)
    with RuntimeStand.open(study/'stand',runtime_binary=runtime) as s:
        rounds=ParserRound(s);need(rounds.active_parser_pin()['previous_overlay_id'] is None,'cisco_bootstrap_not_fresh')
        c,e,h=_route_documents(rounds,cases,seconds)
        route=study/'route';route.mkdir(mode=0o700)
        _write(route/'egress.json',e);_write(route/'https.json',h);_write(route/'campaign.json',c)
    return {'state':'drafted','campaign_sha256':wire(c)[1],'families':len(cases),'shared_quota':c['shared_quota'],'expires_at_ms':c['expires_at_ms'],'owner_approved':False,'external_model_calls':0}

def approve_route(study,runtime,campaign_sha,*,authorize):
    need(authorize is True,'cisco_bootstrap_approval');study=_private_dir(Path(study).absolute());route=_private_dir(study/'route');cb=_private_read(route/'campaign.json',2*1024*1024);eb=_private_read(route/'egress.json',2*1024*1024);hb=_private_read(route/'https.json',2*1024*1024);c=load_json(cb);e=load_json(eb);h=load_json(hb)
    need(cb==canonical_json(c) and eb==canonical_json(e) and hb==canonical_json(h) and digest_bytes(cb)==campaign_sha and digest_bytes(eb)==c['egress_sha256'] and digest_bytes(hb)==c['https_sha256'] and c['format']==FORMAT and c['case_budget']==BUDGET,'cisco_bootstrap_campaign_binding')
    cases=_families(study,[x['family'] for x in c['cases'] if x['material']=='projection'],[x['family'] for x in c['cases'] if x['material']=='independent'])
    need(cases==c['cases'] and c['shared_quota']==_provider_quota(e) and e['max_handoffs']==len(cases)*BUDGET['model_calls'] and e['expires_at_ms']==c['expires_at_ms'] and h['expires_at_ms']==e['expires_at_ms'],'cisco_bootstrap_campaign_binding')
    need(e['plan']==asdict(CONFIRMED_CHAT_PLAN) and e['endpoint']==h['endpoint']==ENDPOINT and e['model']==h['model']==MODEL and h['temperature']==0 and h['completion_token_field']=='max_tokens' and h['timeout_seconds']==BUDGET['timeout_seconds'],'cisco_bootstrap_provider_binding')
    with RuntimeStand.open(study/'stand',runtime_binary=runtime) as s:
        rounds=ParserRound(s);need(all(c[k]==v for k,v in rounds.identity.items()),'cisco_bootstrap_identity');gate=_gate(rounds,_denied,_denied,_denied)
        with s.session.atomic():g=gate.install(eb,digest_bytes(eb),authorize=True);a=approve_https(gate,hb,digest_bytes(hb),authorize=True)
        need(gate.status()['possible_handoffs']==0,'cisco_bootstrap_route_used')
        receipt={'state':'approved','campaign_sha256':campaign_sha,'policy_digest':g['policy_digest'],'https_approval_digest':a['approval_digest'],'shared_quota':c['shared_quota'],'possible_handoffs':gate.status()['possible_handoffs'],'external_model_calls':0}
    # exact private readback; repeated same approval does not overwrite prior receipt.
    approved=route/'approved.json'
    if approved.exists():need(_read(approved)==receipt,'cisco_bootstrap_receipt')
    else:_write(approved,receipt)
    return receipt

def set_key(study,runtime,key,*,authorize):
    need(authorize is True and type(key) is str and re.fullmatch(r'[!-~]+',key) is not None,'cisco_bootstrap_key')
    study=_private_dir(Path(study).absolute());route=_private_dir(study/'route')
    with RuntimeStand.open(study/'stand',runtime_binary=runtime) as s:
        rounds=ParserRound(s);gate,e,h,ed,hd=_installed(rounds);a=_read(route/'approved.json')
        need(a['policy_digest']==ed and a['https_approval_digest']==hd and gate.status()['enabled'],'cisco_bootstrap_route')
        body=(key+'\n').encode('ascii');need(len(body)<=h['max_key_bytes'],'cisco_bootstrap_key')
        folder=route/'keys';folder.mkdir(mode=0o700,exist_ok=True);_private_dir(folder)
        _write_private(folder/(e['secret_version']+'.key'),body);need(_key(folder,e['secret_version'],h['max_key_bytes'])==key,'cisco_bootstrap_key')
    return {'state':'key_ready','network_mode':'disabled','external_model_calls':0}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--study',type=Path,required=True);p.add_argument('--runtime',type=Path,required=True);sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('init');a.add_argument('--approve-synthetic-baseline',action='store_true')
    a=sub.add_parser('draft-route');a.add_argument('--projected-family',action='append',default=[]);a.add_argument('--independent-family',action='append',default=[]);a.add_argument('--campaign-seconds',type=int,required=True)
    a=sub.add_parser('approve-route');a.add_argument('--campaign-sha256',required=True);a.add_argument('--approve-owner-neuraldeep-route',action='store_true')
    a=sub.add_parser('set-key');a.add_argument('--approve-private-key',action='store_true')
    args=p.parse_args(argv)
    try:
        if args.command=='init':result=initialize(args.study,args.runtime,authorize=args.approve_synthetic_baseline)
        elif args.command=='draft-route':result=draft_route(args.study,args.runtime,args.projected_family,args.independent_family,args.campaign_seconds)
        elif args.command=='approve-route':result=approve_route(args.study,args.runtime,args.campaign_sha256,authorize=args.approve_owner_neuraldeep_route)
        else:
            need(args.approve_private_key is True,'cisco_bootstrap_approval')
            import sys
            need(sys.stdin.isatty(),'cisco_bootstrap_interactive_key')
            result=set_key(args.study,args.runtime,getpass.getpass('NeuralDeep API key (hidden): '),authorize=True)
        print(canonical_json(result).decode(),flush=True);return 0
    except Exception:print('{"state":"failed_closed"}',flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
