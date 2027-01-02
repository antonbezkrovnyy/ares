#!/usr/bin/env python3
"""Actual Docker K01 restricted app-role acceptance on an isolated fresh stand."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

REPO=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('stand_k01',REPO/'scripts/stand-k01.py')
k01=importlib.util.module_from_spec(spec);spec.loader.exec_module(k01)


def run(*args, capture=False, check=True, env=None):
    return subprocess.run(args,cwd=REPO,check=check,timeout=1800,env=env,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.DEVNULL if capture else None).stdout


def main():
    with tempfile.TemporaryDirectory(prefix='ares-k01-ci-') as td:
        root=Path(td)/'stand'
        def stand(action,*args):return run('sh','scripts/stand.sh',action,str(root),*args)
        def pg(action,*args,**kw):return run(sys.executable,'scripts/stand-k01.py',action,str(root),*args,**kw)
        started=False
        try:
            stand('init');stand('install')
            stand('operator','init','--demo-policy','--source','synthetic.audit')
            pg('init');pg('install')
            started=True
            pg('provision','--approve-fresh-k01')
            initial=json.loads(pg('research','verify',capture=True))
            assert initial['backend']=='postgres' and initial['binding']=='verified' and initial['published_highwater']==0
            project,password=k01.P.installation(root)
            image=k01.P.strict_json(k01.P.read_file(root/'k01-postgres-image.json'))
            env={k:v for k,v in os.environ.items() if k in k01.ALLOW}
            env.update(COMPOSE_PROJECT_NAME=project,ARES_STAND_NATS_PASSWORD=password,
                       ARES_K01_PG_IMAGE=image['image'],ARES_K01_SECRET_DIR=str(root/'k01-secrets'))
            base=['docker','compose','--project-name',project,'--env-file',str(root/'stand.env'),
                  '-f','compose.stand.yaml','-f','compose.stand-k01.yaml','--profile','operator','--profile','k01',
                  'run','--rm','--no-deps','--pull','never','-T','--entrypoint','python']
            # Dedicated test-only setup process with migration/admin files. It
            # temporarily injects and revokes explicit ACLs on the fresh empty
            # synthetic DB, never a service exposed through the owner launcher.
            acl=run(*base,'k01-setup','/opt/ares/tests/stand_k01_local_role_check.py',
                    '--tampered-acl-only',capture=True,env=env)
            assert acl.strip()==b'Actual disposable PostgreSQL rejects tampered column grants and grant options.'
            base+=['k01-research','/opt/ares/tests/stand_k01_container_check.py']
            receipt=json.loads(run(*base,'publish',capture=True,env=env))
            assert len(receipt['releases'])==3 and receipt['highwater']>0
            pg('stop');pg('start')
            after=json.loads(pg('research','verify',capture=True))
            assert after['published_highwater']==receipt['highwater']
            out=run(*base,json.dumps(receipt,separators=(',',':')),capture=True,env=env)
            assert out.strip()==b'PG-backed knowledge, runtime replay and exact refs survived database/container restart.'
            print('Actual restricted PostgreSQL K01 app role, independent Rust gates, replay and restart verified.')
        finally:
            # Only the disposable project. No volume deletion or broker stop.
            if started:pg('stop',check=False)


if __name__=='__main__':main()
