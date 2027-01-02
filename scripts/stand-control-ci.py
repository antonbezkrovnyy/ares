#!/usr/bin/env python3
"""Disposable real persistent PostgreSQL/Temporal + K01 coordinator acceptance."""
import argparse,importlib.util,json,os,stat,subprocess,sys,tempfile
from pathlib import Path
REPO=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('stand_control_launcher',REPO/'scripts/stand-control.py');C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C);K=C.K;P=C.P

def run(*args,capture=False,check=True,env=None):
    p=subprocess.run(args,cwd=REPO,check=check,timeout=1800,env=env,stdout=subprocess.PIPE if capture else None,stderr=subprocess.DEVNULL if capture else None)
    return p.stdout

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False);parser.add_argument('--resume-test',action='store_true');args=parser.parse_args()
    assert os.getenv('GITHUB_ACTIONS')=='true'
    if args.resume_test:assert os.getenv('RUNNER_ENVIRONMENT')=='github-hosted'
    with tempfile.TemporaryDirectory(prefix='ares-persistent-control-ci-') as td:
        root=Path(td)/'stand'
        def stand(action,*args):return run('sh','scripts/stand.sh',action,str(root),*args)
        def pg(action,*args,**kw):return run(sys.executable,'scripts/stand-k01.py',action,str(root),*args,**kw)
        def ctl(action,*args,**kw):return run(sys.executable,'scripts/stand-control.py',action,str(root),*args,**kw)
        pg_started=False;provisioned=False;control_started=False;ci_started=False;compose=None
        try:
            stand('init');stand('install');stand('operator','init','--demo-policy','--source','synthetic.audit')
            pg('init');pg('install');pg_started=True;pg('provision','--approve-fresh-k01')
            ctl('init','--collect-poll-seconds','1','--collect-limit','32','--temporal-poll-seconds','3','--max-ticks','64','--activity-timeout-seconds','780','--docker-stop-seconds','900','--retention-seconds','86400')
            ctl('install')
            project,password=P.installation(root);ki=P.strict_json(P.read_file(root/'k01-postgres-image.json'));pins=P.strict_json(P.read_file(root/'control-images.json'))
            env={k:v for k,v in os.environ.items() if k in K.ALLOW}
            env.update(COMPOSE_PROJECT_NAME=project,ARES_STAND_NATS_PASSWORD=password,ARES_K01_PG_IMAGE=ki['image'],ARES_K01_SECRET_DIR=str(root/'k01-secrets'),ARES_CONTROL_PG_IMAGE=pins['pg']['image'],ARES_CONTROL_SERVER_IMAGE=pins['server']['image'],ARES_CONTROL_ADMIN_IMAGE=pins['admin']['image'],ARES_CONTROL_SECRET_DIR=str(root/'control-secrets'),ARES_CONTROL_CONFIG=str(root/'control-config.json'),ARES_CONTROL_STOP_SECONDS='900')
            base=['docker','compose','--project-name',project,'--env-file',str(root/'stand.env'),'-f','compose.stand.yaml','-f','compose.stand-k01.yaml','-f','compose.stand-control.yaml','-f','compose.stand-control-ci.yaml','--profile','operator','--profile','k01','--profile','control','--profile','control-ci']
            def compose(*args,capture=False,check=True):return run(*base,*args,capture=capture,check=check,env=env)
            if args.resume_test:
                # Real failed bind mount on this disposable hosted checkout,
                # after actual database bootstrap; no fault hook in production.
                schema=REPO/'deploy/temporal-stand-schema.sh';st=schema.lstat();mode=stat.S_IMODE(st.st_mode)
                assert stat.S_ISREG(st.st_mode) and not schema.is_symlink() and st.st_uid==os.getuid() and mode&0o004
                def denied(*command,reason):
                    cp=subprocess.run([sys.executable,'scripts/stand-control.py',command[0],str(root),*command[1:]],cwd=REPO,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=1800,check=False)
                    assert cp.returncode==1 and cp.stderr.strip()==reason.encode(), 'expected_closed_temporal_failure'
                    return cp.stdout
                def bootstrap_admin(*command):
                    return compose('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','temporal-bootstrap',*command,capture=True)
                def empty_proof():
                    expected={'temporal_database_roles':'verified','schema':'not_migrated','empty_bootstrap':True}
                    assert json.loads(bootstrap_admin('-m','ares_core.stand_temporal_compose','verify-empty-bootstrap'))==expected
                try:
                    schema.chmod(0)
                    failed=denied('provision','--approve-fresh-temporal',reason='stand_control.compose_failed')
                    assert json.loads(failed)=={'temporal_database_roles':'verified','schema':'not_migrated'}
                finally:schema.chmod(mode)
                assert not (root/'control-provisioned.json').exists()
                assert not compose('ps','-a','-q','temporal',capture=True).strip()
                empty_proof()
                denied('provision','--approve-fresh-temporal',reason='stand_control.temporal_volume_not_fresh')
                # An actual unrelated user relation in the SECOND database must
                # stop resume before schema migration on EITHER database.
                fixture_sql="from ares_core.stand_temporal_compose import _dsn; import psycopg; "
                fixture_sql+="db=psycopg.connect(_dsn('runtime','temporal_visibility'),autocommit=True); "
                bootstrap_admin('-c',fixture_sql+"db.execute('CREATE TABLE public.ares_ci_resume_sentinel (synthetic boolean)'); db.close()")
                try:
                    denied('resume-provision','--approve-empty-temporal-resume',reason='stand_control.compose_failed')
                    assert not (root/'control-provisioned.json').exists()
                    assert not compose('ps','-a','-q','temporal',capture=True).strip()
                finally:
                    bootstrap_admin('-c',fixture_sql+"db.execute('DROP TABLE public.ares_ci_resume_sentinel'); db.close()")
                empty_proof()  # failed resume must not have started either migration
                ctl('resume-provision','--approve-empty-temporal-resume');provisioned=True
                receipt_bytes=P.read_file(root/'control-provisioned.json')
                ctl('verify-provision')
                assert P.read_file(root/'control-provisioned.json')==receipt_bytes
                denied('resume-provision','--approve-empty-temporal-resume',reason='stand_control.already_provisioned')
                print('Actual interrupted fresh Temporal bootstrap, nonempty second database denial, empty resume, live namespace receipt verified.')
            else:
                ctl('provision','--approve-fresh-temporal');provisioned=True
            receipt=P.strict_json(P.read_file(root/'control-provisioned.json'))
            def check(command):return json.loads(compose('run','--rm','--no-deps','--pull','never','-T','stand-control-ci',command,capture=True))
            assert check('bootstrap')['phase']=='awaiting_evidence'
            # Standard production wiring: an approved synthetic policy still
            # cannot dispatch any provider. Actual local poll/readback required.
            ctl('start');control_started=True
            initial=json.loads(ctl('status',capture=True).decode().strip().splitlines()[-1])
            assert initial['temporal']==receipt['namespace'] and initial['provider_mode']=='local_provider_unconfigured' and initial['control']['supervisor']['phase']=='awaiting_evidence'
            assert initial['control']['latest_recorded']['recorded_polls']>=1 and initial['control']['latest_recorded']['workflow'] is None
            ctl('stop');control_started=False
            compose('up','--pull','never','--no-build','--detach','--no-recreate','stand-control-ci');ci_started=True
            cid=compose('ps','-a','-q','stand-control-ci',capture=True).decode().strip();assert cid
            assert run('docker','wait',cid,capture=True,env=env).strip()==b'0';ci_started=False
            first=json.loads(ctl('status',capture=True).decode().strip().splitlines()[-1]);assert first['control']['supervisor']['phase']=='executing'
            # Restart actual server and DB with the same named Temporal volume,
            # then stop standard collector before resuming the synthetic worker.
            ctl('stop-services');ctl('start');control_started=True
            restored=json.loads(ctl('status',capture=True).decode().strip().splitlines()[-1]);assert restored['temporal']==receipt['namespace'] and restored['control']['supervisor']['phase']=='executing'
            assert restored['control']['latest_recorded']['workflow'] is None
            ctl('stop');control_started=False
            compose('start','stand-control-ci');ci_started=True
            assert compose('ps','-a','-q','stand-control-ci',capture=True).decode().strip()==cid
            assert run('docker','wait',cid,capture=True,env=env).strip()==b'0';ci_started=False
            final=check('verify');assert final['settled_calls']==20 and final['native_repeat']=='complete'
            final_status=json.loads(ctl('status',capture=True).decode().strip().splitlines()[-1]);assert final_status['temporal']==receipt['namespace'] and final_status['control']['supervisor']['phase']=='completed'
            assert final_status['control']['latest_recorded']['workflow']['phase']=='completed' and final_status['control']['latest_recorded']['recorded_collected']>=1
            print('Actual persistent isolated Temporal namespace and database restart, same synthetic coordinator container, 20 calls, native replay and independent collection verified.')
        finally:
            if ci_started and compose is not None:compose('stop','stand-control-ci',check=False)
            if control_started:ctl('stop',check=False)
            if provisioned:ctl('stop-services',check=False)
            elif compose is not None:compose('stop','temporal','temporal-db',check=False)
            if pg_started:pg('stop',check=False)
if __name__=='__main__':main()
