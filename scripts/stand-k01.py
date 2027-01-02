#!/usr/bin/env python3
"""Opt-in K01 PostgreSQL service, same private stand project and hot runtime-state."""
import argparse,importlib.util,os,re,secrets,stat,sys
from pathlib import Path
SPEC=importlib.util.spec_from_file_location('stand_pilot_helpers',Path(__file__).with_name('stand-pilot.py'))
P=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(P)
TAG='postgres:17.12-bookworm'
DIGEST=re.compile(r'(?:docker.io/library/|library/)?postgres@sha256:[a-f0-9]{64}\Z')
ALLOW={'PATH','HOME','USER','LOGNAME','LANG','LC_ALL','DOCKER_CONFIG','XDG_RUNTIME_DIR'}
NAMES=('admin','migrate','app')
def need(ok,reason):P.need(ok,'stand_k01.'+reason)
def passwords(root,*,init=False):
    d=root/'k01-secrets'
    if init and not d.exists() and not d.is_symlink():d.mkdir(mode=0o700)
    P.private_dir(d)
    for name in NAMES:
        f=d/name
        if init and not f.exists() and not f.is_symlink():P.write_once(f,(secrets.token_hex(32)+'\n').encode(),mode=0o444)
        raw=P.read_file(f,private=False,maxbytes=65)
        need(stat.S_IMODE(f.lstat().st_mode)==0o444 and re.fullmatch(rb'[a-f0-9]{64}\n',raw) is not None,'private_secret')
    need(len({P.read_file(d/n,private=False,maxbytes=65) for n in NAMES})==3,'distinct_secrets')
    return d

def pin(root,env,*,install=False):
    path=root/'k01-postgres-image.json'
    if path.exists() or path.is_symlink():
        d=P.strict_json(P.read_file(path))
        need(type(d) is dict and set(d)=={'image','id'} and DIGEST.fullmatch(d['image']) and P.IMAGE_ID.fullmatch(d['id']),'image_pin')
        if install:P.run(['docker','pull',d['image']],env=env,reason='stand_k01.image_pull')
    else:
        need(install,'install_required')
        P.run(['docker','pull',TAG],env=env,reason='stand_k01.image_pull')
        refs=P.strict_json(P.run(['docker','image','inspect',TAG,'--format','{{json .RepoDigests}}'],env=env,collect=True))
        refs=[r for r in refs if DIGEST.fullmatch(r)];need(len(refs)==1,'image_digest')
        iid=P.run(['docker','image','inspect',refs[0],'--format','{{.Id}}'],env=env,collect=True).decode().strip()
        need(P.IMAGE_ID.fullmatch(iid) is not None,'image_id')
        d={'image':refs[0],'id':iid};P.write_once(path,P.json_bytes(d))
    actual=P.run(['docker','image','inspect',d['image'],'--format','{{.Id}}'],env=env,collect=True).decode().strip()
    need(actual==d['id'],'image_changed');return d

def volume(project,name,env):
    for label,wanted in [('com.docker.compose.project',project),('com.docker.compose.volume',name)]:
        x=P.run(['docker','volume','inspect',project+'_'+name,'--format','{{ index .Labels "'+label+'" }}'],env=env,collect=True).decode().strip()
        need(x==wanted,'volume_identity')

def parse(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);sub=p.add_subparsers(dest='action',required=True)
    for x in ('init','install','provision','start','status','research','stop'):
        q=sub.add_parser(x,allow_abbrev=False);q.add_argument('installation',type=Path)
        if x=='provision':q.add_argument('--approve-fresh-k01',action='store_true',required=True)
        if x=='research':q.add_argument('args',nargs=argparse.REMAINDER)
    return p.parse_args(argv)
def main(argv=None):
    a=parse(argv);root=a.installation
    try:
        project,nats_password=P.installation(root);sd=passwords(root,init=a.action=='init')
        if a.action=='init':print('Private K01 role credentials created. Install then explicitly provision.');return 0
        env={k:v for k,v in os.environ.items() if k in ALLOW};P.engine(env);image=pin(root,env,install=a.action=='install')
        env.update(COMPOSE_PROJECT_NAME=project,ARES_STAND_NATS_PASSWORD=nats_password,ARES_K01_PG_IMAGE=image['image'],ARES_K01_SECRET_DIR=str(sd))
        base=['docker','compose','--project-name',project,'--env-file',str(root/'stand.env'),'-f',str(P.REPO/'compose.stand.yaml'),'-f',str(P.REPO/'compose.stand-k01.yaml'),'--profile','operator','--profile','k01']
        def compose(*args,collect=False,timeout=None):return P.run(base+list(args),env=env,collect=collect,timeout=timeout,reason='stand_k01.compose_failed')
        def research(*args):return compose('run','--rm','--no-deps','--pull','never','-T','k01-research',*args,collect=True)
        def check_container(require=False):
            raw=compose('ps','-a','-q','k01-db',collect=True).decode().split()
            if not raw:need(not require,'database_container');return
            need(len(raw)==1 and re.fullmatch(r'[a-f0-9]{12,64}',raw[0]),'database_container')
            def inspect(fmt):
                return P.strict_json(P.run(['docker','inspect',raw[0],'--format',fmt],env=env,collect=True))
            for fmt,wanted in [('{{json .Image}}',image['id']),('{{json .HostConfig.PortBindings}}',None)]:
                d=inspect(fmt)
                need(d==wanted or (wanted is None and d=={}),'database_image_or_ports')
            mounts=inspect('{{json .Mounts}}')
            expected=[('volume',project+'_k01-data','/var/lib/postgresql/data',True),
                      ('bind',str(sd/'admin'),'/run/k01/admin',False)]
            actual=[(m.get('Type'),m.get('Name') if m.get('Type')=='volume' else m.get('Source'),
                     m.get('Destination'),m.get('RW')) for m in mounts]
            need(sorted(actual)==sorted(expected),'database_mounts')
            networks=inspect('{{json .NetworkSettings.Networks}}')
            need(set(networks)=={project+'_k01'},'database_network')
        def start():
            check_container();compose('up','--pull','never','--no-build','--detach','--wait','--wait-timeout','180','--no-recreate','k01-db');check_container(True);volume(project,'k01-data',env)
        def output(raw):sys.stdout.buffer.write(raw);sys.stdout.flush()
        if a.action=='install':
            P.run(['docker','image','inspect',project+'-operator','--format','{{.Id}}'],env=env,collect=True,reason='stand_k01.operator_install_required')
            compose('config','--quiet');print('Pinned PostgreSQL image and Compose configuration verified.');return 0
        volume(project,'runtime-state',env)
        if a.action=='provision':
            pre=P.strict_json(research('preflight'));need(pre['state'] in {'fresh','pending','active'},'preflight')
            existing=P.run(['docker','volume','ls','--filter','name='+project+'_k01-data','--format','{{.Name}}'],env=env,collect=True).decode().splitlines()
            if project+'_k01-data' in existing:volume(project,'k01-data',env)
            else:need(pre['state']=='fresh','database_volume_missing')
            start()
            # Active binding is readback only: never provision fresh DB assets
            # or silently rewrite grants against a replaced active authority.
            if pre['state']!='active':
                output(compose('run','--rm','--no-deps','--pull','never','-T','k01-setup',collect=True,timeout=180))
                output(research('configure'))
            output(research('verify'));return 0
        volume(project,'k01-data',env)
        if a.action=='start':start();output(research('verify'));return 0
        if a.action=='status':
            check_container(True);output(compose('ps','-a','--format','{{.Name}} {{.Service}} {{.State}} {{.Health}}','k01-db',collect=True));output(research('verify'));return 0
        if a.action=='research':
            need(bool(a.args) and a.args[0] not in {'preflight','configure'},'research_command');check_container(True);output(research(*a.args));return 0
        if a.action=='stop':
            check_container(True);compose('stop','k01-db');print('K01 database stopped; all project volumes retained.');return 0
    except (P.PilotError,OSError,ValueError,TypeError,KeyError,AttributeError) as e:
        print(str(e) if isinstance(e,P.PilotError) else 'stand_k01.failed_closed',file=sys.stderr);return 1
    return 1
if __name__=='__main__':raise SystemExit(main())
