"""Opt-in one-case owner-local control adapter for the existing Temporal workflow.
Only exact digests and closed status summaries enter Temporal history. Semantic
plans remain private and the protocol stops where independently approved evidence
is absent. The caller holds the existing source daemon lock for worker lifetime.
"""
from .contracts import validate_id,content_digest,digest_bytes
from .stand_learning import need,now,is_digest
from .stand_research import _document,_read_private
from .stand_live_chain import LiveFullChain
from .stand_control_backend import ControlBackend,ControlLimits
from .stand_worker import _daemon_lock

FORMAT='ares.stand.live-full-chain.control/1'
OPS=('normalize','taxonomy','publish','assemble','activate','replay')
PHASE_OP={'normalization_ready':'normalize','normalization_running':'normalize','taxonomy_ready':'taxonomy','taxonomy_running':'taxonomy','taxonomy_staged':'publish','taxonomy_publishing':'publish','taxonomy_published':'assemble','assembled':'activate','activating':'activate','replaying':'replay'}
FIELDS=set('format scope source operator_id case_id chain_policy_digest control_id allowed_operations normalization_plan_sha256 normalization_approval_digest expires_at_epoch case_timeout_seconds'.split())

def _config(body,sha,authorize):
    need(authorize is True,'live_chain_control_approval');p=_document(body,sha)
    need(type(p) is dict and set(p)==FIELDS and p['format']==FORMAT and is_digest(p['chain_policy_digest']) and validate_id(p['case_id'])==p['case_id'] and validate_id(p['control_id'])==p['control_id'],'live_chain_control_binding')
    a=p['allowed_operations'];need(type(a) is list and bool(a) and a==[n for n in OPS if n in a],'live_chain_control_operations')
    need(type(p['expires_at_epoch']) is int and type(p['case_timeout_seconds']) is int and 1<=p['case_timeout_seconds']<=86400,'live_chain_control_timeout')
    if 'normalize' in a:need(is_digest(p['normalization_plan_sha256']) and is_digest(p['normalization_approval_digest']),'live_chain_control_normalization')
    else:need(p['normalization_plan_sha256'] is None and p['normalization_approval_digest'] is None,'live_chain_control_normalization')
    return p

class LiveChainSupervisor:
    def __init__(self,stand,config,normalization_path,secret_directory):
        self.chain=LiveFullChain(stand);self.p=config;self.path=normalization_path;self.secret=secret_directory
        self.binding={k:config[k] for k in ('scope','source','operator_id')};self.binding['policy_digest']=content_digest(config)
        self.cid=config['case_id'];cp,_,_=self.chain._get(self.cid)
        need(content_digest(cp)==config['chain_policy_digest'] and all(cp[k]==config[k] for k in ('scope','source','operator_id')) and config['expires_at_epoch']<=cp['expires_at_epoch'],'live_chain_control_case')
        if 'normalize' in config['allowed_operations']:need(cp['normalization_plan_sha256']==config['normalization_plan_sha256'],'live_chain_control_normalization')
    def status(self):
        r=self.chain.status(self.cid)['receipt'];state=r['state'];action=PHASE_OP.get(state)
        if state=='completed':phase='completed'
        elif state=='revoked':phase='revoked'
        elif state in ('blocked','needs_reconcile'):phase='needs_review'
        elif now()>=self.p['expires_at_epoch']:phase='expired'
        elif state=='awaiting_taxonomy_evidence' or action not in self.p['allowed_operations']:phase='awaiting_evidence'
        elif action in ('activate','replay'):phase='activating'
        else:phase='executing'
        return {**self.binding,'phase':phase,'enabled':phase in ('activating','executing'),'operator_reconcile_required':state=='needs_reconcile'}
    def tick(self,*,temporal_operation):
        validate_id(temporal_operation);status=self.status();need(status['enabled'],'live_chain_control_inactive')
        state=self.chain.status(self.cid)['receipt']['state'];action=PHASE_OP[state];need(action in self.p['allowed_operations'],'live_chain_control_operation')
        if action=='normalize':
            raw=_read_private(self.path);need(digest_bytes(raw)==self.p['normalization_plan_sha256'],'live_chain_control_normalization');plan=_document(raw,self.p['normalization_plan_sha256']);need(plan['budget']['lease_seconds']<=self.p['case_timeout_seconds'],'live_chain_control_timeout')
            self.chain.normalize(self.cid,raw,self.p['normalization_plan_sha256'],authorize=True,approval_digest=self.p['normalization_approval_digest'],secret_directory=self.secret)
        elif action=='taxonomy':
            cp,v,_=self.chain._get(self.cid);tax,_=self.chain._taxonomy(cp,v);plan,_,_=tax._get(cp['taxonomy_case_id']);need(plan['budget']['lease_seconds']<=self.p['case_timeout_seconds'],'live_chain_control_timeout')
            self.chain.taxonomy(self.cid,self.secret,authorize=True)
        else:getattr(self.chain,action)(self.cid,authorize=True)
        return self.status()

def make_backend(root,runtime,body,sha,limits,*,normalization_path=None,secret_directory=None,authorize):
    p=_config(body,sha,authorize);a=p['allowed_operations'];need(type(limits) is ControlLimits and limits.activity_timeout_seconds>=p['case_timeout_seconds']+180,'temporal_control_timeout')
    need(('normalize' in a)==(normalization_path is not None) and (bool(set(a)&{'normalize','taxonomy'}))==(secret_directory is not None),'live_chain_control_paths')
    b={k:p[k] for k in ('scope','source','operator_id')};b['policy_digest']=content_digest(p)
    return ControlBackend(root,runtime,b,limits,supervisor_factory=lambda stand:LiveChainSupervisor(stand,p,normalization_path,secret_directory),case_timeout_seconds=p['case_timeout_seconds'])

async def run_worker(client,root,runtime,body,sha,limits,*,normalization_path=None,secret_directory=None,stop=None,authorize):
    """Existing workflow and activity definitions, dedicated binding/task queue."""
    from .stand_control_backend import supervisor_task_queue
    from .stand_control_temporal import run_supervisor_worker,notify_supervisor
    backend=make_backend(root,runtime,body,sha,limits,normalization_path=normalization_path,secret_directory=secret_directory,authorize=authorize);b=backend.binding;queue=supervisor_task_queue(b)
    with _daemon_lock(root):
        handle=await notify_supervisor(client,b,task_queue=queue,limits=limits)
        if stop is not None:
            await run_supervisor_worker(client,root=root,runtime_binary=runtime,binding=b,task_queue=queue,limits=limits,stop=stop,backend=backend)
            return handle
        # Operator CLI is a finite owner-approved control run. Observe worker
        # failure promptly; never repeat an interrupted activity or the case.
        import asyncio
        local_stop=asyncio.Event()
        worker=asyncio.create_task(run_supervisor_worker(client,root=root,runtime_binary=runtime,binding=b,task_queue=queue,limits=limits,stop=local_stop,backend=backend))
        result=asyncio.create_task(handle.result())
        try:
            done,_=await asyncio.wait((worker,result),return_when=asyncio.FIRST_COMPLETED)
            if worker in done:
                await worker
                raise RuntimeError('live chain control worker stopped')
            return await result
        finally:
            local_stop.set()
            if not result.done():result.cancel()
            await worker

def main(argv=None):
    import argparse,asyncio
    from pathlib import Path
    from .stand_learning import js
    cli=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);cli.add_argument('--root',required=True,type=Path);cli.add_argument('--runtime',type=Path);cli.add_argument('--control',required=True,type=Path);cli.add_argument('--sha256',required=True);cli.add_argument('--normalization-plan',type=Path);cli.add_argument('--secret-directory',type=Path);cli.add_argument('--temporal-address',required=True);cli.add_argument('--namespace',required=True);cli.add_argument('--poll-seconds',required=True,type=int);cli.add_argument('--max-ticks',required=True,type=int);cli.add_argument('--activity-timeout-seconds',required=True,type=int);cli.add_argument('--approve-chain-control',action='store_true',required=True)
    a=cli.parse_args(argv)
    async def work():
        from temporalio.client import Client
        body=_read_private(a.control);limits=ControlLimits(a.poll_seconds,a.max_ticks,a.activity_timeout_seconds)
        # Validate trusted owner-local config before even opening Temporal.
        make_backend(a.root,a.runtime,body,a.sha256,limits,normalization_path=a.normalization_plan,secret_directory=a.secret_directory,authorize=True)
        client=await Client.connect(a.temporal_address,namespace=a.namespace)
        return await run_worker(client,a.root,a.runtime,body,a.sha256,limits,normalization_path=a.normalization_plan,secret_directory=a.secret_directory,authorize=True)
    try:print(js(asyncio.run(work())),flush=True);return 0
    except Exception:print(js({'error':'live_chain_control.failed_closed'}),flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
