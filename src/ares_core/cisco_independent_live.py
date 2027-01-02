"""One manually authorized independent synthetic Cisco parser study on a fresh runner.

No corpus paths, caller samples, rule exports, retry or production promotion.
Only fixed aggregate output and an owner-key-encrypted K07 envelope leave the stand.
"""
from __future__ import annotations
import argparse,os,re,subprocess,time
from dataclasses import asdict,replace
from pathlib import Path
from uuid import uuid4
from .contracts import canonical_json,content_digest,digest_bytes,MAX_WIRE_BYTES
from .domains import SOURCE,baseline_rules,baseline_examples
from .runtime_stand import RuntimeStand,_DEFAULT,_private_dir
from .fixture_ingress import FixtureApproval,FixtureIngress
from .cisco_independent_teaching import FAMILIES,material,output
from .experiment_admission import CONFIRMED_CHAT_PLAN
from .stand_parser_round import ParserRound,POLICY
from .stand_parser_round_https import ReviewedHTTPSRound,_gate,_denied
from .stand_parser_round_cli import ENDPOINT,MODEL,OwnerEncryptedTrace,_draft,_write_private
from .provider_egress_gate import FORMAT as EGRESS
from .provider_https_transport import FORMAT as HTTPS,approve_https
from .stand_learning import need

REPO='antonbezkrovnyy/ares'
ACTOR='antonbezkrovnyy'
FINGERPRINT='54de12756cef3e165c9370800ecd7a2178965953abd7baa2ef75fc5bddb0fc36'
DEADLINE=3600
MODEL_CALLS=120
TOOL_CALLS=240
INPUT=121616
OUTPUT=16384
SECRET='PARSER_AI_API_KEY'

def uid():return str(uuid4())
def wire(v):
    body=canonical_json(v);return body,digest_bytes(body)

def verify_runner(expected):
    need(type(expected) is str and re.fullmatch('[0-9a-f]{40}',expected) is not None,'independent_runner_sha')
    want={'GITHUB_REPOSITORY':REPO,'GITHUB_ACTOR':ACTOR,'GITHUB_TRIGGERING_ACTOR':ACTOR,'GITHUB_EVENT_NAME':'workflow_dispatch','GITHUB_SHA':expected,'GITHUB_RUN_ATTEMPT':'1'}
    need(all(os.environ.get(k)==v for k,v in want.items()),'independent_runner_identity')
    root=Path(__file__).resolve().parents[2]
    actual=subprocess.run(['git','-C',str(root),'rev-parse','HEAD'],check=True,capture_output=True,timeout=10).stdout.decode().strip()
    need(actual==expected,'independent_runner_checkout')

def run(workspace,runtime,family,key,public_key,fingerprint,encrypted,*,authorize):
    need(authorize is True and family in FAMILIES and type(key) is str and 0<len(key.encode('utf-8'))<=4096 and re.fullmatch(r'[!-~]+',key) is not None,'independent_runner_approval')
    workspace=_private_dir(Path(workspace).absolute());need(not any(workspace.iterdir()),'independent_runner_workspace')
    # Generate only independently authored fixtures from a fresh private seed.
    seed=os.urandom(32);fixtures=workspace/'fixtures';manifest=output(fixtures,seed,approve=True);d=material(seed)[family]
    root=workspace/'stand';secrets=workspace/'secret';secrets.mkdir(mode=0o700);version=uid();secret=secrets/(version+'.key')
    trace=None
    try:
        with RuntimeStand.create(root,SOURCE,policy=replace(_DEFAULT,ttl_seconds=DEADLINE+900),runtime_binary=runtime) as stand:
            pin=stand.admit_native(baseline_rules(),[{**r,'scope':stand.scope} for r in baseline_examples()]);stand.activate_native(pin['bundle_id'],None,uid());rounds=ParserRound(stand);review=ReviewedHTTPSRound(rounds,fixtures)
            item=manifest['files'][family]['training'];raw='\n'.join(d['training'])+'\n';body=raw.encode('ascii')
            approval=FixtureApproval(stand.scope,stand.source,uid(),stand.operator_id,item['sha256'],'synthetic_fixture',True,len(body),len(d['training']))
            delivery=FixtureIngress(root/'fixture-uploads.db',fixtures,stand.flow,scope=stand.scope,source=stand.source,operator_id=stand.operator_id).ingest_file(approval,item['file']);need(delivery['status']=='ingested' and delivery['acknowledged']==len(d['training']) and len(delivery['rows'])==len(d['training']),'independent_runner_ingest');stand.collect();oid=delivery['rows'][0]['observation_id'];f=stand.feedback(oid,1);need(stand.observation(oid)['outcome']=='unknown_format','independent_runner_ingest')
            expires=int(time.time())+DEADLINE;cost={'currency':'USD','amount':'0'}
            quota={'max_concurrent':12,'max_calls':MODEL_CALLS,'max_input_tokens':MODEL_CALLS*INPUT,'max_output_tokens':MODEL_CALLS*OUTPUT,'max_cost':cost}
            egress={'format':EGRESS,**rounds.identity,'account_id':uid(),'endpoint':ENDPOINT,'model':MODEL,'payer':'customer','route_kind':'customer_provider','classification':'synthetic_fixture','secret_version':version,'expires_at_ms':expires*1000,'plan':asdict(CONFIRMED_CHAT_PLAN),'max_handoffs':MODEL_CALLS,'max_input_total':quota['max_input_tokens'],'max_output_total':quota['max_output_tokens'],'max_cost':cost,'max_call_cost':cost,'input_rate':'0','output_rate':'0','included_plan_authorized':True}
            https={**{k:egress[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':HTTPS,'policy_digest':content_digest(egress),'streaming':True,'temperature':0,'completion_token_field':'max_tokens','timeout_seconds':900,'max_response_wire_bytes':MAX_WIRE_BYTES,'max_key_bytes':4096,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
            plan={'format':POLICY,**rounds.identity,'classification':'synthetic_fixture','transport':'approved_https_independent','previous_pin':rounds.active_parser_pin(),'representative':{'observation_id':oid,'attempt':1,'input_sha256':digest_bytes(d['training'][0].encode()),'feedback_ref':f['feedback_ref']},'rule_id':'independent.cisco.'+family,'training':d['training'],'controls':d['controls'],'blind_controls':d['blind_controls'],'owner_contract':d['owner_contract'],'budget':{'model_calls':MODEL_CALLS,'tool_calls':TOOL_CALLS,'max_steps':MODEL_CALLS+TOOL_CALLS,'max_input_tokens':INPUT,'max_output_tokens':OUTPUT,'context_results':32,'context_evidence':64,'max_corrections':4,'lease_seconds':DEADLINE},'shared_quota':quota,'expires_at_epoch':expires}
            gate=_gate(rounds,_denied,_denied,_denied)
            with stand.session.atomic():gate.install(*wire(egress),authorize=True);approve_https(gate,*wire(https),authorize=True)
            rid=rounds.approve(*wire(plan),authorize=True)['receipt']['round_id'];rounds.prepare(rid,authorize=True);a=_draft(rounds,review,rid,family);review.approve_material(rid,*wire(a),authorize=True)
            trace=OwnerEncryptedTrace(root,public_key,fingerprint,encrypted)
            _write_private(secret,(key+'\n').encode());del key
            result=review.run(rid,secrets,authorize_https=True,trace_capture=trace);receipt=result['receipt'];sealed=trace.finish()
            state=receipt['state'];need(state in ('staged','blocked','needs_reconcile'),'independent_runner_state')
            proof=receipt.get('proof') or {};transport=receipt.get('transport_trace') or {}
            with stand.session.atomic() as db:
                calls=db.execute('SELECT state FROM f04_call WHERE scope=? AND task_id=?',(stand.session.scope_key,receipt['task_id'])).fetchall()
            settled=sum(x['state']=='settled' for x in calls);unsettled=sum(x['state'] not in ('settled','released') for x in calls)
            # Never include family/rule/fixture/digests, task IDs or trace metadata.
            # A staged candidate stays private: no publication or activation.
            return {'state':state,'possible_handoffs':gate.status()['possible_handoffs'],'model_calls_recorded':transport.get('model_calls_recorded'),'tool_calls_recorded':transport.get('tool_calls'),'validation_passed':bool(proof.get('validation',{}).get('native_passed') and proof.get('validation',{}).get('owner_passed')),'blind_passed':bool(proof.get('blind',{}).get('native_passed') and proof.get('blind',{}).get('owner_passed')),'encrypted_owner_trace':sealed,'publication':False,'activation':False,'provider_calls_recorded':len(calls),'settled_calls':settled,'unsettled_calls':unsettled,'feedback_count':len(transport['feedback']) if type(transport.get('feedback')) is list else None,'peer_regression_passed':proof.get('peer_regression_passed') is True}
    finally:
        if trace is not None:trace.close()
        if secret.exists():secret.unlink()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--workspace',type=Path,required=True);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--family',choices=FAMILIES,required=True);p.add_argument('--expected-sha',required=True);p.add_argument('--owner-public-key-file',type=Path,required=True);p.add_argument('--owner-public-key-fingerprint',required=True);p.add_argument('--encrypted-trace-output',type=Path,required=True);p.add_argument('--approve-independent-synthetic-provider',action='store_true');a=p.parse_args(argv)
    # Remove the secret from child process environment before any git/runtime subprocess.
    key=os.environ.pop(SECRET,None)
    try:
        verify_runner(a.expected_sha)
        need(a.owner_public_key_fingerprint==FINGERPRINT,'independent_runner_recipient')
        result=run(a.workspace,a.runtime,a.family,key,a.owner_public_key_file,a.owner_public_key_fingerprint,a.encrypted_trace_output,authorize=a.approve_independent_synthetic_provider)
        print(canonical_json(result).decode(),flush=True)
        return 0 if result['state']=='staged' and result['encrypted_owner_trace'] else 1
    except Exception:
        print('{"state":"failed_closed"}',flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
