#!/usr/bin/env python3
"""Explicit synthetic one-case supervisor Compose wiring on the existing K01 project."""
import argparse
import hashlib
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

SPEC=importlib.util.spec_from_file_location('stand_k01_helpers',Path(__file__).with_name('stand-k01.py'))
K=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(K);P=K.P

def need(ok,reason):P.need(ok,'stand_supervisor.'+reason)

def parse(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);sub=p.add_subparsers(dest='action',required=True)
    for name in ('approve','status','start','stop','revoke'):
        q=sub.add_parser(name,allow_abbrev=False);q.add_argument('installation',type=Path)
        if name=='approve':
            q.add_argument('--policy',type=Path,required=True);q.add_argument('--sha256',required=True)
            q.add_argument('--approve-synthetic-supervision',required=True,action='store_true')
        if name=='revoke':q.add_argument('--approve',required=True,action='store_true')
        if name=='start':
            q.add_argument('--poll-seconds',required=True,type=int)
            q.add_argument('--approve-synthetic-supervision',required=True,action='store_true')
            q.add_argument('--ci-synthetic-peer',action='store_true')
    return p.parse_args(argv)

def main(argv=None):
    a=parse(argv);root=a.installation
    try:
        project,password=P.installation(root);sd=K.passwords(root)
        env={k:v for k,v in os.environ.items() if k in K.ALLOW};P.engine(env);image=K.pin(root,env)
        # Never pass ambient model/DSN credentials or Compose overrides.
        env.update(COMPOSE_PROJECT_NAME=project,ARES_STAND_NATS_PASSWORD=password,ARES_K01_PG_IMAGE=image['image'],ARES_K01_SECRET_DIR=str(sd))
        if a.action=='start':
            need(1<=a.poll_seconds<=3600,'poll_limit');env['ARES_SUPERVISOR_POLL_SECONDS']=str(a.poll_seconds)
        base=['docker','compose','--project-name',project,'--env-file',str(root/'stand.env'),'-f',str(P.REPO/'compose.stand.yaml'),'-f',str(P.REPO/'compose.stand-k01.yaml'),'-f',str(P.REPO/'compose.stand-supervisor.yaml')]
        if a.action=='start' and a.ci_synthetic_peer:
            need(os.getenv('GITHUB_ACTIONS')=='true','ci_synthetic_only')
            base+=['-f',str(P.REPO/'compose.stand-supervisor-ci.yaml')]
        base+=['--profile','operator','--profile','k01','--profile','supervisor']
        def compose(*args,collect=False):return P.run(base+list(args),env=env,collect=collect,reason='stand_supervisor.compose_failed',timeout=180)
        def admin(*args):return compose('run','--rm','--no-deps','--pull','never','-T','k01-supervisor-admin',*args,collect=True)
        def output(raw):sys.stdout.buffer.write(raw);sys.stdout.flush()
        def check_supervisor(*,required=False):
            raw=compose('ps','-a','-q','k01-supervisor',collect=True).decode().split()
            if not raw:need(not required,'container_missing');return
            need(len(raw)==1 and re.fullmatch(r'[a-f0-9]{12,64}',raw[0]),'container_identity')
            cid=raw[0]
            def inspect(fmt):return P.strict_json(P.run(['docker','inspect',cid,'--format',fmt],env=env,collect=True))
            iid=P.run(['docker','image','inspect',project+'-operator','--format','{{.Id}}'],env=env,collect=True).decode().strip()
            need(P.IMAGE_ID.fullmatch(iid) is not None and inspect('{{json .Image}}')==iid,'container_image')
            need(inspect('{{json .HostConfig.PortBindings}}') in (None,{}),'container_ports')
            expected=[('volume',project+'_runtime-state','/var/lib/ares',True),('bind',str(sd/'app'),'/run/k01/app',False)]
            mounts=inspect('{{json .Mounts}}');actual=[(m.get('Type'),m.get('Name') if m.get('Type')=='volume' else m.get('Source'),m.get('Destination'),m.get('RW')) for m in mounts if m.get('Type') in ('volume','bind')]
            need(sorted(actual)==sorted(expected) and all(m.get('Type') in ('volume','bind') or (m.get('Type')=='tmpfs' and m.get('Destination')=='/tmp') for m in mounts),'container_mounts')
            need(set(inspect('{{json .NetworkSettings.Networks}}'))=={project+'_k01'},'container_network')
            need(inspect('{{json .Config.User}}')=='65532:65532' and inspect('{{json .HostConfig.ReadonlyRootfs}}') is True,'container_user_or_rootfs')
            need(inspect('{{json .Config.Entrypoint}}')==['python','/opt/ares/tests/stand_supervisor_container_check.py'] and inspect('{{json .Config.Cmd}}')==['run','--poll-seconds',str(a.poll_seconds)],'container_command')

        K.volume(project,'runtime-state',env);K.volume(project,'k01-data',env)
        if a.action=='stop':
            compose('stop','k01-supervisor');print('Supervisor stopped; database and project volumes retained.');return 0
        # Reuse the already hardened K01 exact image/mount/network/binding check.
        P.run([sys.executable,str(P.REPO/'scripts/stand-k01.py'),'status',str(root)],env=env,reason='stand_supervisor.k01_not_verified',timeout=180)
        if a.action=='approve':
            body=P.read_file(a.policy,maxbytes=2*1024*1024)
            need(hashlib.sha256(body).hexdigest()==a.sha256,'policy_digest')
            # Private host file remains 0600; only its bytes on stdin go to the
            # one-shot container. Never put policy material into arguments/env.
            result=subprocess.run(base+['run','--rm','--no-deps','--pull','never','-T','k01-supervisor-admin','approve-stdin',a.sha256,'--approve-synthetic-supervision'],input=body,env=env,capture_output=True,timeout=180)
            need(result.returncode==0,'approval_failed');output(result.stdout);return 0
        if a.action=='revoke':output(admin('revoke','--approve'));return 0
        if a.action=='status':
            output(compose('ps','-a','--format','{{.Name}} {{.Service}} {{.State}} {{.Health}}','k01-supervisor',collect=True))
            output(admin('status'));return 0
        if a.action=='start':
            active=P.run(['docker','ps','--filter','label=com.docker.compose.project='+project,'--filter','label=com.docker.compose.service=worker','--format','{{.ID}}'],env=env,collect=True)
            need(not active.strip(),'worker_must_be_stopped')
            st=P.strict_json(admin('status'))['supervisor'];need(st.get('enabled') is True,'policy_not_enabled')
            # Default deployment contains no peer or provider credentials. Only
            # a fresh synthetic CI fixture may select the local scripted peer.
            need(a.ci_synthetic_peer and st.get('source')=='synthetic.audit','local_provider_unconfigured')
            check_supervisor();compose('config','--quiet');compose('up','--pull','never','--no-build','--detach','--no-recreate','k01-supervisor');check_supervisor(required=True)
            print('Synthetic supervisor launched; use status for actual durable phase.');return 0
    except (P.PilotError,OSError,ValueError,TypeError,KeyError,AttributeError,subprocess.TimeoutExpired) as e:
        print(str(e) if isinstance(e,P.PilotError) else 'stand_supervisor.failed_closed',file=sys.stderr);return 1
    return 1
if __name__=='__main__':raise SystemExit(main())
