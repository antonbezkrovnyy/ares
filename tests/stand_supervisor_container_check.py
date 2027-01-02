"""Disposable Compose acceptance only: finite actual loopback fixture, no real model."""
import argparse
from dataclasses import asdict,replace
from datetime import datetime,timedelta,timezone
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json,os,sys,time
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
from ares_core._f04 import timestamp
from ares_core.contracts import canonical_json,content_digest,load_json
from ares_core.coordinated_research import DOMAINS,StageLimits
from ares_core.domains import SOURCE
from ares_core.downstream_research import document_catalog,document_cases
from ares_core.gateway import Limits
from ares_core.knowledge_pilot import _row,_captures,_complete,_wire
from ares_core.research_gateway import _script_rule
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_learning import DYNAMIC,POLICY as LEARNING
from ares_core.stand_learning_execution import POLICY as EXECUTION,wire
from ares_core.stand_learning_activation import POLICY as ACTIVATION
from ares_core.stand_learning_supervisor import POLICY,LearningSupervisor,main as supervisor_main
from ares_core.stand_supervisor_compose import ROOT,prepare_environment,bind
from ares_core.stand_research import StandResearch
from test_stand_research import prepare,route,KEY,MODEL,uid
from test_stand_k18_plans import StandK18Tests

PORT=18080
NAMES={n:'operator.archive.'+n for n in DOMAINS}

def output(value):print(canonical_json(value).decode(),flush=True)

def bootstrap():
    with RuntimeStand.open(ROOT) as stand,StandResearch(stand) as svc:
        bind(stand);sup=LearningSupervisor(stand)
        assert stand.source==SOURCE and stand.active_pin() is None and stand.status()['runtime']['accepted']==0
        assert svc.reader.snapshot()==0 and sup.status()['phase']=='disabled'
        with TemporaryDirectory() as td:
            _,unknown,raw,pin,docs=prepare(stand,svc,do_prepare=False,ingress_class='synthetic_fixture',input_root=Path(td)/'input')
        plan=load_json(docs[0]);suite=load_json(docs[2]);ident={k:plan[k] for k in ('scope','source','operator_id')}
        learning={'format':LEARNING,**ident,'expires_at_epoch':int(time.time())+600,'max_decisions':32,
            'profiles':[{'input_sha256':plan['input_sha256'],'runtime_pin':pin,'plan_template':{k:v for k,v in plan.items() if k not in DYNAMIC},'suite':suite}]}
        profile=content_digest(learning['profiles'][0]);r=route(SimpleNamespace(server_port=PORT))
        r=replace(r,credential=None,config=replace(r.config,timeout_seconds=60),admission=replace(r.admission,calls=36,case_timeout_seconds=600,io_timeout_seconds=60),max_input_total=3_000_000,max_output_total=60_000)
        route_doc={'config':asdict(r.config),'admission':asdict(r.admission),'max_cost':r.max_cost,'max_call_cost':r.max_call_cost,'max_input_total':r.max_input_total,'max_output_total':r.max_output_total,'customer_authorized':True}
        total=asdict(Limits(1,36,3_000_000,60_000,{'currency':'USD','amount':'10'}));local=asdict(Limits(1,12,1_000_000,20_000,{'currency':'USD','amount':'3'}))
        deadline=timestamp(datetime.now(timezone.utc)+timedelta(seconds=420));downstream={}
        for n in DOMAINS[1:]:
            catalog=[{k:v for k,v in item.items() if k!='domain'} for item in document_catalog() if item['domain']==n]
            teaching,frozen=document_cases(n,{'ref':{'scope':stand.scope}},lambda row:canonical_json(row).decode())
            def sample(item):return {'observation_id':item['observation_id'],'raw':item['stage']}
            if n=='normalization':
                expected={'outcome':'unique_match','captures':_captures(_row(user='stand-teaching',bytes='711'),'/')}
                caps=[{'kind':'extraction.capture','field':'bytes','required':True}]
            else:
                expected={'outcome':'normalized','values':{'event_time':{'type':'timestamp','unit':None,'value':'2026-09-11T10:00:00Z'},'actor':{'type':'string','unit':None,'value':'stand-teaching'},'action':{'type':'string','unit':None,'value':'read'},'document':{'type':'string','unit':None,'value':'doc-12'},'size_bytes':{'type':'integer','unit':'bytes','value':711}}}
                caps=[{'kind':'semantic.field','field':'size_bytes','type':'integer','unit':'bytes','required':True,'canonical':None}]
            downstream[n]={'rule_id':NAMES[n],'version':'1.0.0','catalog':catalog,'training':[sample(x) for x in teaching],'frozen':[dict(x,upstream=sample(x['upstream'])) for x in frozen],'required_capabilities':caps,'upstream_expected':expected}
        execution={'format':EXECUTION,**ident,'learning_policy_digest':content_digest(learning),'profile_digest':profile,'route':route_doc,'route_sha256':wire(route_doc)[1],'admission':{'approval_deadline':deadline,'case_deadline':deadline,'case_limits':total,'shared_limits':{n:total for n in ('provider','tenant','payer')},'owners':{n:{'route_limits':local,'stage_limits':asdict(StageLimits(12,16,65536,2048,16,0))} for n in DOMAINS}},'downstream':downstream}
        activation={'format':ACTIVATION,**ident,'execution_policy_digest':content_digest(execution),'profile_digest':profile,'previous_pin':pin,'input_sha256':plan['input_sha256'],'expected':_complete(_row(user='stand-teaching',bytes='711')),'expires_at_epoch':learning['expires_at_epoch'],'rollback_on_replay_failure':True}
        policy={'format':POLICY,**ident,'collect_limit':32,'learning':learning,'execution':execution,'activation':activation}
        status=sup.approve(*wire(policy),authorize=True);assert status['phase']=='awaiting_evidence'
        output({'phase':status['phase'],'policy_digest':status['policy_digest']})


def run(poll):
    with RuntimeStand.open(ROOT) as stand:
        bind(stand);sup=LearningSupervisor(stand);st=sup.status()
        assert stand.source==SOURCE
        if not st['enabled']:
            output({'phase':st['phase'],'dispatch':False});return
        assert st['phase'] in ('awaiting_evidence','executing','activating')
        with stand.session.atomic() as db:
            b=sup._row(db)[0];_,ep,_=sup._bound(db,b);policy=ep[0]
        cfg=policy['route']['config']
        assert cfg['endpoint']==f'http://127.0.0.1:{PORT}/chat/completions' and cfg['model']==MODEL and cfg['api_key_env']=='ARES_STAND_KEY'
        with stand.session.atomic() as db:
            assert sup.learning._policy(db)[0]['profiles'][0]['plan_template']['classification']=='synthetic_fixture'
    calls=[];errors=[];peer=SimpleNamespace(names=NAMES,calls=[])
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_POST(self):
            try:
                assert self.path=='/chat/completions' and self.headers['Authorization']=='Bearer '+KEY
                size=int(self.headers['Content-Length']);assert 0<size<=8*1024*1024
                raw=self.rfile.read(size);assert all(x not in raw for x in (b'private-blind',b'private-adaptive',b'unseen-negative',b'release-check',b'boundary-check'))
                view=json.loads(json.loads(raw)['messages'][1]['content']);decision=StandK18Tests.decide(peer,view)
                if decision.get('action')=='propose':decision['rule']=_script_rule(decision['rule'],{'view':{'domain':view['domain']}})
                calls.append(1)
                reply={'model':MODEL,'choices':[{'finish_reason':'stop','message':{'content':json.dumps({'decision':decision})}}],'usage':{'prompt_tokens':100,'completion_tokens':30,'total_tokens':130}}
                out=json.dumps(reply).encode();self.send_response(200);self.send_header('Content-Length',str(len(out)));self.end_headers();self.wfile.write(out)
            except Exception:errors.append(1);self.send_error(400)
    server=ThreadingHTTPServer(('127.0.0.1',PORT),Handler);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
    os.environ['ARES_STAND_KEY']=KEY
    try:
        first=st['phase']=='awaiting_evidence'
        rc=supervisor_main(['--root',str(ROOT),'run','--poll-seconds',str(poll),'--max-polls','1' if first else '64'])
        assert rc==0 and not errors and (not calls if first else len(calls)==20)
    finally:
        os.environ.pop('ARES_STAND_KEY',None);server.shutdown();server.server_close();thread.join()


def verify():
    with RuntimeStand.open(ROOT) as stand,StandResearch(stand,existing_knowledge=True) as svc:
        bind(stand);sup=LearningSupervisor(stand);st=sup.status()
        assert st['phase']=='completed' and st['active_pin']==st['activation']['target_pin'] and st['activation']['replay_proof']['attempt']==2
        assert svc.reader.snapshot()>0
        def accounting():
            with stand.session.atomic() as db:
                states=dict(db.execute('SELECT state,count(*) FROM f04_call GROUP BY state').fetchall())
                handoffs=db.execute('SELECT count(*) FROM k18_http_handoffs').fetchone()[0]
            return states,handoffs
        assert accounting()==({'settled':20},20)
        assert stand.ingest(uid(),0,_wire(_row(user='stand-teaching',bytes='711')))['outcome']=='complete'
        assert accounting()==({'settled':20},20)
        output({'phase':'completed','settled_calls':20,'durable_http_handoffs':20,'native_repeat':'complete','published_highwater':svc.reader.snapshot()})


def main():
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('command',choices=('bootstrap','run','verify'));p.add_argument('--poll-seconds',type=int,default=1);a=p.parse_args()
    assert os.environ.get('ARES_CI_SYNTHETIC_SUPERVISOR')=='1' and 1<=a.poll_seconds<=3600
    prepare_environment()
    if a.command=='bootstrap':bootstrap()
    elif a.command=='run':run(a.poll_seconds)
    else:verify()
if __name__=='__main__':main()
