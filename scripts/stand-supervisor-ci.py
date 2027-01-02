#!/usr/bin/env python3
"""Actual disposable same-volume supervisor + restricted K01 container restart."""
import importlib.util,json,os,subprocess,sys,tempfile
from pathlib import Path
REPO=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('stand_k01',REPO/'scripts/stand-k01.py');k01=importlib.util.module_from_spec(spec);spec.loader.exec_module(k01)

def run(*args,capture=False,check=True,env=None):
    p=subprocess.run(args,cwd=REPO,check=check,timeout=1800,env=env,stdout=subprocess.PIPE if capture else None,stderr=subprocess.DEVNULL if capture else None)
    return p.stdout

def main():
    assert os.getenv('GITHUB_ACTIONS')=='true'
    with tempfile.TemporaryDirectory(prefix='ares-supervisor-ci-') as td:
        root=Path(td)/'stand'
        def stand(action,*args):return run('sh','scripts/stand.sh',action,str(root),*args)
        def pg(action,*args,**kw):return run(sys.executable,'scripts/stand-k01.py',action,str(root),*args,**kw)
        def supervisor(action,*args,**kw):return run(sys.executable,'scripts/stand-supervisor.py',action,str(root),*args,**kw)
        started=False;sup_started=False
        try:
            stand('init');stand('install');stand('operator','init','--demo-policy','--source','synthetic.audit')
            pg('init');pg('install');started=True;pg('provision','--approve-fresh-k01')
            project,password=k01.P.installation(root);image=k01.P.strict_json(k01.P.read_file(root/'k01-postgres-image.json'))
            env={k:v for k,v in os.environ.items() if k in k01.ALLOW}
            env.update(COMPOSE_PROJECT_NAME=project,ARES_STAND_NATS_PASSWORD=password,ARES_K01_PG_IMAGE=image['image'],ARES_K01_SECRET_DIR=str(root/'k01-secrets'),ARES_SUPERVISOR_POLL_SECONDS='1')
            base=['docker','compose','--project-name',project,'--env-file',str(root/'stand.env'),'-f','compose.stand.yaml','-f','compose.stand-k01.yaml','-f','compose.stand-supervisor.yaml','-f','compose.stand-supervisor-ci.yaml','--profile','operator','--profile','k01','--profile','supervisor']
            def compose(*args,capture=False):return run(*base,*args,capture=capture,env=env)
            def check(command):
                out=compose('run','--rm','--no-deps','--pull','never','-T','-e','ARES_CI_SYNTHETIC_SUPERVISOR=1','--entrypoint','python','k01-supervisor-admin','/opt/ares/tests/stand_supervisor_container_check.py',command,capture=True)
                return json.loads(out)
            assert check('bootstrap')['phase']=='awaiting_evidence'
            # Standard production service cannot dispatch any provider.
            inactive=json.loads(compose('run','--rm','--no-deps','--pull','never','-T','k01-supervisor-admin','run',capture=True))
            assert inactive['provider_mode']=='local_provider_unconfigured' and inactive['this_invocation_dispatch_authorized'] is False
            options=('--poll-seconds','1','--approve-synthetic-supervision','--ci-synthetic-peer')
            supervisor('start',*options);sup_started=True
            cid=compose('ps','-a','-q','k01-supervisor',capture=True).decode().strip();assert cid
            assert run('docker','wait',cid,capture=True,env=env).strip()==b'0'
            # Restart exact same persisted service after first durable preparation.
            state=supervisor('status',capture=True).decode().strip().splitlines();assert json.loads(state[-1])['supervisor']['phase']=='executing'
            supervisor('start',*options)
            after=compose('ps','-a','-q','k01-supervisor',capture=True).decode().strip();assert after==cid
            assert run('docker','wait',cid,capture=True,env=env).strip()==b'0'
            final=check('verify');assert final['settled_calls']==20 and final['native_repeat']=='complete'
            print('Actual Compose restricted K01 supervisor, same-container restart, 20 scripted calls, native replay and reuse verified.')
        finally:
            if sup_started:supervisor('stop',check=False)
            if started:pg('stop',check=False)
if __name__=='__main__':main()
