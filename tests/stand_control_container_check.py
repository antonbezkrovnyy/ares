"""Disposable persistent control service proof, finite loopback peer only."""
import asyncio,json,os,sys
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace
from ares_core.runtime_stand import RuntimeStand,StandError
from ares_core.domains import SOURCE
from ares_core.stand_learning_supervisor import LearningSupervisor
from ares_core.stand_control import run_control,status
from ares_core.stand_control_backend import ControlBackend,_op,supervisor_workflow_id
from ares_core.stand_temporal_compose import ROOT,configured,verified_client
from ares_core.stand_supervisor_compose import prepare_environment,bind
from ares_core.research_gateway import _script_rule
from stand_supervisor_container_check import bootstrap,verify,PORT,NAMES,KEY,MODEL,uid,output
from test_stand_k18_plans import StandK18Tests

async def wait(fn,accept,timeout=300):
    async def loop():
        while True:
            try:
                value=await asyncio.to_thread(fn)
                if accept(value):return value
            except StandError as e:
                if str(e)!='stand.busy':raise
            await asyncio.sleep(.1)
    return await asyncio.wait_for(loop(),timeout)

async def run():
    doc,pl,cl,bp,url=configured();assert bp is None and url is None
    client,ns=await verified_client(doc)
    with RuntimeStand.open(ROOT) as stand:
        bind(stand);sup=LearningSupervisor(stand);st=sup.status();assert stand.source==SOURCE and st['enabled']
        b={k:st[k] for k in ('scope','source','operator_id','policy_digest')}
        with stand.session.atomic() as db:
            binding=sup._row(db)[0];lp,ep,_=sup._bound(db,binding)
        cfg=ep[0]['route']['config']
        assert cfg['endpoint']==f'http://127.0.0.1:{PORT}/chat/completions' and cfg['model']==MODEL and cfg['api_key_env']=='ARES_STAND_KEY'
        assert lp[0]['profiles'][0]['plan_template']['classification']=='synthetic_fixture'
    first=st['phase']=='awaiting_evidence';peer=SimpleNamespace(names=NAMES,calls=[]);errors=[];calls=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_POST(self):
            try:
                assert self.path=='/chat/completions' and self.headers['Authorization']=='Bearer '+KEY
                size=int(self.headers['Content-Length']);assert 0<size<=8*1024*1024
                raw=self.rfile.read(size);assert all(x not in raw for x in (b'private-blind',b'private-adaptive',b'unseen-negative',b'release-check',b'boundary-check'))
                view=json.loads(json.loads(raw)['messages'][1]['content']);decision=StandK18Tests.decide(peer,view)
                if decision.get('action')=='propose':decision['rule']=_script_rule(decision['rule'],{'view':{'domain':view['domain']}})
                calls.append(1);reply={'model':MODEL,'choices':[{'finish_reason':'stop','message':{'content':json.dumps({'decision':decision})}}],'usage':{'prompt_tokens':100,'completion_tokens':30,'total_tokens':130}}
                out=json.dumps(reply).encode();self.send_response(200);self.send_header('Content-Length',str(len(out)));self.end_headers();self.wfile.write(out)
            except Exception:errors.append(1);self.send_error(400)
    server=ThreadingHTTPServer(('127.0.0.1',PORT),Handler);thread=Thread(target=server.serve_forever,daemon=True);thread.start();os.environ['ARES_STAND_KEY']=KEY
    stop=asyncio.Event();task=asyncio.create_task(run_control(root=ROOT,client=client,poll_limits=pl,control_limits=cl,stop=stop,authorized_binding=b,verify_context=bind))
    try:
        if first:
            backend=ControlBackend(ROOT,None,b,cl);req={'binding':b,'limits_digest':backend.limit_digest,'sequence':1,'operation_id':_op(b,1)}
            receipt=await wait(lambda:backend.tick_status(req),lambda v:v['status']=='completed',timeout=60)
            assert receipt['phase']=='executing'
        else:
            final=await wait(lambda:status(ROOT),lambda s:((s['latest_recorded'] or {}).get('workflow') or {}).get('phase')=='completed')
            assert final['supervisor']['phase']=='completed' and final['latest_recorded']['workflow']['id']==supervisor_workflow_id(b)
            before=final['latest_recorded']['recorded_collected']
            def intake():
                with RuntimeStand.open(ROOT) as s:return s.flow.intake(s.scope,s.source,uid(),0,'independent-synthetic-unrecognized-after-terminal')
            await wait(intake,lambda v:v['outcome']=='received')
            await wait(lambda:status(ROOT),lambda s:(s['latest_recorded'] or {}).get('recorded_collected',0)>before)
    finally:
        stop.set()
        try:await asyncio.wait_for(task,timeout=120)
        finally:os.environ.pop('ARES_STAND_KEY',None);server.shutdown();server.server_close();thread.join()
    assert not errors
    with RuntimeStand.open(ROOT) as s:
        end=LearningSupervisor(s).status();assert end['phase']==('executing' if first else 'completed')
        if first:
            with s.session.atomic() as db:
                table=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='f04_call'").fetchone()
                assert not table or db.execute('SELECT count(*) FROM f04_call').fetchone()[0]==0
    output({'phase':end['phase'],'namespace':ns['namespace'],'workflow_id':supervisor_workflow_id(b),'this_run_posts':len(calls)})


def main():
    assert os.environ.get('ARES_CI_SYNTHETIC_SUPERVISOR')=='1' and len(sys.argv)==2 and sys.argv[1] in ('bootstrap','run','verify')
    prepare_environment()
    if sys.argv[1]=='bootstrap':bootstrap()
    elif sys.argv[1]=='verify':verify()
    else:asyncio.run(run())
if __name__=='__main__':main()
