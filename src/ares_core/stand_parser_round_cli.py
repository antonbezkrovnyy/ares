"""Explicit owner-local NeuralDeep reviewed parser-only round CLI.

No background/default task or secret fallback. Only intentional owner-private
files, separate approval/dispatch/publish controls and bounded existing gates.
"""
from __future__ import annotations
import argparse,os,tempfile
from pathlib import Path
from contextlib import nullcontext
from .contracts import canonical_json,content_digest,digest_bytes,load_json
from .runtime_stand import RuntimeStand,_private_dir
from .stand_worker import _daemon_lock,WorkerError
from .stand_research import _read_private,_document
from .stand_learning import need,js,LearningError
from .stand_parser_round import ParserRound,LIVE_CLASS,LIVE_TRANSPORT,HTTPS_MODES
from .stand_parser_round_https import ReviewedHTTPSRound,FORMAT as PROJECTED_APPROVAL,INDEPENDENT_FORMAT,LIVE_FORMAT,_gate,_denied,_local_digest,draft_tenant_transition,approve_tenant_transition
from .provider_egress_gate import EgressError
from .provider_https_transport import approve_https,_load_approval
from .cisco_teaching_projection import FORMAT as PROJECTED,_private_read
from .cisco_independent_teaching import FORMAT as INDEPENDENT

ENDPOINT='https://api.neuraldeep.ru/v1/chat/completions'
MODEL='qwen4-unlim-xl'


def _neuraldeep(policy):
    need(policy['endpoint']==ENDPOINT and policy['model']==MODEL and policy['classification'] in ('synthetic_fixture',LIVE_CLASS),'parser_round_cli_neuraldeep_route')


def _installed(rounds):
    gate=_gate(rounds,_denied,_denied,_denied)
    with rounds.session.atomic() as db:
        p,_,d,_,_=gate._current(db);row=db.execute('SELECT digest FROM provider_https_approval WHERE scope=? AND source=? AND operator_id=?',rounds.key).fetchone()
    need(row is not None,'parser_round_cli_route_missing')
    e,h=_load_approval(gate,row['digest']);need(e==p,'parser_round_cli_route_binding');_neuraldeep(e);need(h.get('temperature')==0 and h.get('completion_token_field')=='max_tokens','parser_round_cli_payload')
    return gate,e,h,d,row['digest']


def _draft(rounds,review,rid,family):
    p,v,_=rounds._get(rid);need(v['state']=='prepared' and p.get('transport') in HTTPS_MODES,'parser_round_cli_task')
    gate,e,h,d,hd=_installed(rounds)
    common={**rounds.identity,'round_id':rid,'task_id':v['task_id'],'family':family,'teaching_digests':[digest_bytes(x.encode('utf-8','strict')) for x in p['training']],
            'owner_contract_digest':content_digest(p['owner_contract']),'local_controls_digest':_local_digest(p),'egress_policy_digest':d,'https_approval_digest':hd,
            'expires_at_ms':min(p['expires_at_epoch']*1000,e['expires_at_ms'],h['expires_at_ms']),'original_or_holdout_egress':False}
    if p.get('transport')==LIVE_TRANSPORT:
        x=rounds._live_projection(p);m=x['manifest'];need(family==m['family'],'parser_round_cli_live_family')
        common['expires_at_ms']=min(common['expires_at_ms'],x['representative']['expires']*1000)
        a={'format':LIVE_FORMAT,**common,'classification':LIVE_CLASS,'live_manifest_digest':content_digest(m),'origin_receipt_digest':content_digest(x['origin_receipt'])}
        review._validate(p,v,a,gate);return a
    raw=_private_read(review.root/'manifest.json',2*1024*1024);manifest=load_json(raw)
    need(type(manifest) is dict and type(manifest.get('files')) is dict and family in manifest['files'],'parser_round_cli_manifest')
    if manifest['format']==PROJECTED:
        a={'format':PROJECTED_APPROVAL,**common,'classification':'synthetic_projected_teaching','projection_manifest_sha256':digest_bytes(raw),'projection_file_sha256':manifest['files'][family]['sha256']}
    elif manifest['format']==INDEPENDENT:
        a={'format':INDEPENDENT_FORMAT,**common,'classification':'independently_authored_synthetic_teaching','independent_manifest_sha256':digest_bytes(raw),'independent_file_digests':{k:x['sha256'] for k,x in manifest['files'][family].items()}}
    else:raise LearningError('learning.parser_round_cli_manifest')
    review._validate(p,v,a,gate) # no approval, task/model or transport effect
    return a


def _write_private(path,body):
    path=Path(path).absolute();_private_dir(path.parent)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(body);f.flush();os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


class OwnerEncryptedTrace:
    """Private K07 capture; export only a second, owner-key-encrypted envelope."""
    def __init__(self,root,key_file,fingerprint,output):
        from .research_trace import ResearchTrace,validate_recipient
        self.output=Path(output).absolute();_private_dir(self.output.parent)
        need(not self.output.exists() and not self.output.is_symlink(),'parser_round_cli_trace_output')
        self.pem=_private_read(key_file,4096);self.key=validate_recipient(self.pem,fingerprint);self.fingerprint=fingerprint
        self.temp=tempfile.TemporaryDirectory(prefix='.parser-owner-trace-',dir=root)
        self.trace=ResearchTrace(Path(self.temp.name),synthetic_authorized=True,public_key=self.pem,fingerprint=fingerprint)
        self.captured=False;self.failed=False
    def __call__(self,owner,material,domain,tr,route,workflow,gateway,p,ep,ha):
        from .experiment_admission import OWNER_EVIDENCE,TASK_DECISION_LIMIT,TASK_TOOL_LIMIT
        try:
            task=owner.get_task(tr['id']);calls=workflow.reconcile(tr['id'])['calls'];pending=sum(x['state'] not in ('settled','released') for x in calls)
            b=p['budget'];journal={'status':'running' if task['state'] in ('RUNNING','VALIDATING','VALIDATED') else 'stopped','acceptance_policy':OWNER_EVIDENCE,'activation_policy':'admit-only',
                'experiment':{'provider_plan':ep['plan'],'run':{'task_model_calls':b['model_calls'],'task_tool_calls':b['tool_calls'],'max_input_tokens_per_call':b['max_input_tokens'],'max_output_tokens_per_call':b['max_output_tokens'],'io_timeout_ms':ha['timeout_seconds']*1000},'representation':{'domain_model_decisions':TASK_DECISION_LIMIT,'domain_tool_invocations':TASK_TOOL_LIMIT}},
                'accounting':{'status':'reconciliation_required' if pending else 'confirmed','unsettled_calls':pending}}
            self.trace.snapshot(journal);self.trace.capture(owner,material,domain,tr,route,workflow,gateway);self.captured=True
        except Exception:
            self.failed=True;raise LearningError('learning.parser_round_cli_trace_unavailable') from None
    def record_latency(self,call_id,ms):self.trace.record_latency(call_id,ms)
    def finish(self):
        from .research_trace import PUBLIC_FILE,OWNER_FILE,MAX_PUBLIC,MAX_ENVELOPE,SCALABLE_VERSION,_read_file,_decoded,public_projection,seal
        if not self.captured or self.failed:return False
        try:
            folder=Path(self.temp.name);public=_read_file(folder/PUBLIC_FILE,MAX_PUBLIC);inner=_read_file(folder/OWNER_FILE,MAX_ENVELOPE)
            need(public['version']==SCALABLE_VERSION and canonical_json(public_projection(public))==canonical_json(public),'parser_round_cli_trace_invalid')
            _decoded(inner,public,self.fingerprint)
            # Static public AAD reveals no task/sample/candidate/trace metadata.
            aad={'version':SCALABLE_VERSION,'profile':'ares.cisco.owner-only/1'}
            outer=seal(aad,{'format':'ares.cisco.owner-trace/1','trace_public':public,'trace_owner':inner},self.key,self.fingerprint)
            _write_private(self.output,canonical_json(outer));return True
        except Exception:return False
    def close(self):self.temp.cleanup()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);parser.add_argument('--root',type=Path,required=True);parser.add_argument('--material-root',type=Path,required=True);parser.add_argument('--runtime',type=Path)
    sub=parser.add_subparsers(dest='command',required=True)
    a=sub.add_parser('install-route');a.add_argument('--egress-policy',type=Path,required=True);a.add_argument('--egress-sha256',required=True);a.add_argument('--https-approval',type=Path,required=True);a.add_argument('--https-sha256',required=True);a.add_argument('--approve-owner-route',action='store_true')
    a=sub.add_parser('draft-tenant-quota-transition');a.add_argument('--output',type=Path,required=True)
    a=sub.add_parser('approve-tenant-quota-transition');a.add_argument('--policy',type=Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--approve-cumulative-tenant-limit-transition',action='store_true')
    a=sub.add_parser('approve-round');a.add_argument('--plan',type=Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--approve-reviewed-parser-plan',action='store_true')
    a=sub.add_parser('prepare');a.add_argument('--round-id',required=True);a.add_argument('--approve-local-task',action='store_true')
    a=sub.add_parser('draft-material');a.add_argument('--round-id',required=True);a.add_argument('--family',required=True);a.add_argument('--output',type=Path,required=True)
    a=sub.add_parser('approve-material');a.add_argument('--round-id',required=True);a.add_argument('--material',type=Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--approve-projected-or-independent-teaching',action='store_true')
    a=sub.add_parser('run');a.add_argument('--round-id',required=True);a.add_argument('--secret-directory',type=Path,required=True);a.add_argument('--approve-neuraldeep-dispatch',action='store_true');a.add_argument('--owner-trace-key',type=Path);a.add_argument('--owner-trace-fingerprint');a.add_argument('--encrypted-trace-output',type=Path)
    for name in ('publish','activate'):
        a=sub.add_parser(name);a.add_argument('--round-id',required=True);a.add_argument('--approve-local-parser-overlay',action='store_true')
    a=sub.add_parser('status');a.add_argument('--round-id',required=True)
    a=sub.add_parser('revoke');a.add_argument('--round-id',required=True);a.add_argument('--approve-revoke',action='store_true')
    args=parser.parse_args(argv)
    try:
        root=_private_dir(args.root.absolute());material_root=_private_dir(args.material_root.absolute())
        flags={'approve-tenant-quota-transition':'approve_cumulative_tenant_limit_transition','install-route':'approve_owner_route','approve-round':'approve_reviewed_parser_plan','prepare':'approve_local_task','approve-material':'approve_projected_or_independent_teaching','run':'approve_neuraldeep_dispatch','publish':'approve_local_parser_overlay','activate':'approve_local_parser_overlay','revoke':'approve_revoke'}
        if args.command in flags:need(getattr(args,flags[args.command]) is True,'parser_round_cli_approval')
        with (_daemon_lock(root) if args.command!='status' else nullcontext()),RuntimeStand.open(root,runtime_binary=args.runtime) as stand:
            rounds=ParserRound(stand);review=ReviewedHTTPSRound(rounds,material_root)
            if args.command=='install-route':
                ep=_read_private(args.egress_policy);hp=_read_private(args.https_approval);p=_document(ep,args.egress_sha256);h=_document(hp,args.https_sha256);_neuraldeep(p);_neuraldeep(h);need(type(h.get('temperature')) is int and h['temperature']==0 and h.get('completion_token_field')=='max_tokens','parser_round_cli_payload')
                gate=_gate(rounds,_denied,_denied,_denied)
                with stand.session.atomic():
                    route=gate.install(ep,args.egress_sha256,authorize=True);approval=approve_https(gate,hp,args.https_sha256,authorize=True)
                result={'policy_digest':route['policy_digest'],'https_approval_digest':approval['approval_digest'],'external_model_calls':0}
            elif args.command=='draft-tenant-quota-transition':
                _,ep,_,_,_=_installed(rounds);a=draft_tenant_transition(rounds,ep);body=canonical_json(a);_write_private(args.output,body);result={'approval_digest':content_digest(a),'sha256':digest_bytes(body),'prior_revision':a['previous_revision'],'existing_accounting':a['existing_accounting'],'provider_quota':a['provider_quota'],'new_tenant_limits':a['new_tenant_limits'],'owner_approved':False}
            elif args.command=='approve-tenant-quota-transition':
                _,ep,_,_,_=_installed(rounds);result=approve_tenant_transition(rounds,ep,_read_private(args.policy),args.sha256,authorize=True)
            elif args.command=='approve-round':
                body=_read_private(args.plan);p=_document(body,args.sha256);need(p.get('transport') in HTTPS_MODES,'parser_round_cli_transport');_,e,_,_,_=_installed(rounds);need(e['classification']==(LIVE_CLASS if p.get('transport')==LIVE_TRANSPORT else 'synthetic_fixture'),'parser_round_cli_transport');result=rounds.approve(body,args.sha256,authorize=True)
            elif args.command=='prepare':result=rounds.prepare(args.round_id,authorize=True)
            elif args.command=='draft-material':
                a=_draft(rounds,review,args.round_id,args.family);body=canonical_json(a);_write_private(args.output,body)
                result={'round_id':args.round_id,'material_sha256':digest_bytes(body),'approval_digest':content_digest(a),'classification':a['classification'],'owner_egress_approval':False,'external_model_calls':0}
            elif args.command=='approve-material':_installed(rounds);result=review.approve_material(args.round_id,_read_private(args.material),args.sha256,authorize=True)
            elif args.command=='run':
                _installed(rounds);chosen=(args.owner_trace_key,args.owner_trace_fingerprint,args.encrypted_trace_output);need(all(chosen) or not any(chosen),'parser_round_cli_trace_arguments')
                if all(chosen):
                    trace=OwnerEncryptedTrace(root,*chosen)
                    try:
                        result=review.run(args.round_id,args.secret_directory,authorize_https=True,trace_capture=trace)
                        result={**result,'encrypted_owner_trace':trace.finish()}
                    finally:trace.close()
                else:result=review.run(args.round_id,args.secret_directory,authorize_https=True)
            elif args.command=='publish':result=rounds.publish(args.round_id,authorize=True)
            elif args.command=='activate':result=rounds.activate(args.round_id,authorize=True)
            elif args.command=='revoke':result=rounds.revoke(args.round_id,authorize=True)
            else:result=rounds.status(args.round_id)
        print(js(result),flush=True);return 0
    except (LearningError,EgressError,WorkerError) as e:print(js({'error':str(e)}),flush=True);return 1
    except Exception:print(js({'error':'parser_round_cli_failed_closed'}),flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
