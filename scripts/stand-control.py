#!/usr/bin/env python3
"""Owner-operated persistent private Temporal control plane."""
import argparse,fcntl,hashlib,importlib.util,math,os,re,secrets,stat,sys,time
from pathlib import Path
SPEC=importlib.util.spec_from_file_location('stand_k01_helpers',Path(__file__).with_name('stand-k01.py'));K=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(K);P=K.P
TAGS={'pg':'postgres:16.16-bookworm','server':'temporalio/server:1.33.0','admin':'temporalio/admin-tools:1.33.0'}
FORMAT='ares.stand.control.config/1'
def need(ok,reason):P.need(ok,'stand_control.'+reason)
def parse(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);sub=p.add_subparsers(dest='action',required=True)
    for name in ('init','install','provision','resume-provision','verify-provision','start','status','stop','stop-services'):
        q=sub.add_parser(name,allow_abbrev=False);q.add_argument('installation',type=Path)
        if name=='init':
            for k in ('collect-poll-seconds','collect-limit','temporal-poll-seconds','max-ticks','activity-timeout-seconds','docker-stop-seconds','retention-seconds'):q.add_argument('--'+k,type=int,required=True)
            q.add_argument('--publish-limit',type=int,default=0);q.add_argument('--broker-policy',type=Path);q.add_argument('--broker-policy-sha256')
        if name=='provision':q.add_argument('--approve-fresh-temporal',action='store_true',required=True)
        if name=='resume-provision':q.add_argument('--approve-empty-temporal-resume',action='store_true',required=True)
    return p.parse_args(argv)
def validate_config(doc,project):
    fields={'format','project','namespace','retention_seconds','poll_limits','control_limits','docker_stop_seconds','broker_policy'}
    need(type(doc) is dict and set(doc)==fields and doc['format']==FORMAT and doc['project']==project and doc['namespace']=='ares-control-'+project,'config_identity')
    p,c=doc['poll_limits'],doc['control_limits']
    need(type(p) is dict and set(p)=={'poll_seconds','collect_limit','publish_limit'} and type(c) is dict and set(c)=={'poll_seconds','max_ticks','activity_timeout_seconds'},'limits')
    vals=(*p.values(),*c.values(),doc['docker_stop_seconds'],doc['retention_seconds']);need(all(type(v) is int for v in vals),'limits')
    need(1<=p['poll_seconds']<=3600 and 1<=p['collect_limit']<=128 and 0<=p['publish_limit']<=1000 and 1<=c['poll_seconds']<=3600 and 1<=c['max_ticks']<=2**31-1 and 1<=c['activity_timeout_seconds']<=86400+180 and doc['docker_stop_seconds']>c['activity_timeout_seconds']+90 and 86400<=doc['retention_seconds']<=2**31-1,'limits')
    b=doc['broker_policy']
    if b is None:need(p['publish_limit']==0,'broker_policy');return
    ints={'max_messages','max_bytes','max_message_bytes','replicas','max_deliver','max_ack_pending','max_consumers','max_waiting'}
    seconds={'max_age','duplicate_window','ack_wait','retry_delay','max_retry_delay','io_timeout','fetch_timeout'}
    need(type(b) is dict and set(b)==ints|seconds and p['publish_limit']>0,'broker_policy')
    need(all(type(b[k]) is int and 0<b[k]<=2**63-1 for k in ints) and all(type(b[k]) in (int,float) and math.isfinite(b[k]) and 0<b[k]<=10**9 for k in seconds),'broker_policy')
    need(512<=b['max_message_bytes']<=min(8*1024*1024,b['max_bytes']) and b['duplicate_window']<=b['max_age'] and b['ack_wait']<b['max_age'] and b['retry_delay']<=b['max_retry_delay']<b['max_age'] and 1<=b['replicas']<=5 and 1<=b['max_deliver']<=1000 and b['io_timeout']<b['ack_wait'],'broker_policy')

def config(root,project,password,a):
    d=root/'control-secrets';p=root/'control-config.json';init=a.action=='init'
    if init:
        broker=None
        if a.broker_policy is not None:
            raw=P.read_file(a.broker_policy,maxbytes=65536);need(hashlib.sha256(raw).hexdigest()==a.broker_policy_sha256,'broker_policy_digest');broker=P.strict_json(raw);need(type(broker) is dict and 1<=a.publish_limit<=1000,'broker_policy')
        else:need(a.broker_policy_sha256 is None and a.publish_limit==0,'broker_policy')
        doc={'format':FORMAT,'project':project,'namespace':'ares-control-'+project,'retention_seconds':a.retention_seconds,'poll_limits':{'poll_seconds':a.collect_poll_seconds,'collect_limit':a.collect_limit,'publish_limit':a.publish_limit},'control_limits':{'poll_seconds':a.temporal_poll_seconds,'max_ticks':a.max_ticks,'activity_timeout_seconds':a.activity_timeout_seconds},'docker_stop_seconds':a.docker_stop_seconds,'broker_policy':broker}
        need(1<=a.collect_poll_seconds<=3600 and 1<=a.collect_limit<=128 and 1<=a.temporal_poll_seconds<=3600 and 1<=a.max_ticks<=2**31-1 and 1<=a.activity_timeout_seconds<=86400+180 and a.docker_stop_seconds>a.activity_timeout_seconds+90 and 86400<=a.retention_seconds<=2**31-1,'limits')
        validate_config(doc,project);P.write_once(p,P.json_bytes(doc),mode=0o444)
        if not d.exists() and not d.is_symlink():d.mkdir(mode=0o700)
    raw=P.read_file(p,private=False);doc=P.strict_json(raw);validate_config(doc,project);need(stat.S_IMODE(p.lstat().st_mode)==0o444,'config_identity');P.private_dir(d)
    for name in ('admin','runtime'):
        f=d/name
        if init and not f.exists() and not f.is_symlink():P.write_once(f,(secrets.token_hex(32)+'\n').encode(),mode=0o444)
        need(re.fullmatch(rb'[a-f0-9]{64}\n',P.read_file(f,private=False,maxbytes=65)) is not None and stat.S_IMODE(f.lstat().st_mode)==0o444,'secret_file')
    need(P.read_file(d/'admin',private=False)!=P.read_file(d/'runtime',private=False),'distinct_secrets')
    if doc['broker_policy'] is not None:
        f=d/'nats';expected=(password+'\n').encode()
        if init:P.write_once(f,expected,mode=0o444)
        need(P.read_file(f,private=False,maxbytes=49)==expected and stat.S_IMODE(f.lstat().st_mode)==0o444,'nats_secret')
    return doc,p,d,hashlib.sha256(raw).hexdigest()

def pin(root,env,*,install=False):
    path=root/'control-images.json';old=path.exists() or path.is_symlink()
    pins=P.strict_json(P.read_file(path)) if old else {};need(not old or type(pins) is dict and set(pins)==set(TAGS),'image_pin')
    for key,tag in TAGS.items():
        repository=tag.rsplit(':',1)[0];rx=re.compile(r'(?:docker.io/)?'+('(?:library/)?' if key=='pg' else '')+re.escape(repository)+r'@sha256:[a-f0-9]{64}\Z')
        if not old:
            need(install,'install_required');P.run(['docker','pull',tag],env=env,reason='stand_control.image_pull')
            refs=P.strict_json(P.run(['docker','image','inspect',tag,'--format','{{json .RepoDigests}}'],env=env,collect=True));refs=[r for r in refs if rx.fullmatch(r)];need(len(refs)==1,'image_digest')
            iid=P.run(['docker','image','inspect',refs[0],'--format','{{.Id}}'],env=env,collect=True).decode().strip();pins[key]={'image':refs[0],'id':iid}
        image=pins[key];need(type(image) is dict and set(image)=={'image','id'} and rx.fullmatch(image['image']) and P.IMAGE_ID.fullmatch(image['id']),'image_pin')
        if old and install:P.run(['docker','pull',image['image']],env=env,reason='stand_control.image_pull')
        actual=P.run(['docker','image','inspect',image['image'],'--format','{{.Id}}'],env=env,collect=True).decode().strip();need(actual==image['id'],'image_changed')
    if not old:P.write_once(path,P.json_bytes(pins))
    return pins

def main(argv=None):
    a=parse(argv);root=a.installation;lock=None
    try:
        project,password=P.installation(root);doc,cf,sd,config_digest=config(root,project,password,a)
        if a.action=='init':print('Private Temporal control configuration created; install/provision explicit.');return 0
        if a.action in ('provision','resume-provision','verify-provision'):
            lock=os.open(root/'control-provision.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600);st=os.fstat(lock)
            need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,'provision_lock')
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError:need(False,'provision_busy')
        env={k:v for k,v in os.environ.items() if k in K.ALLOW};P.engine(env);pins=pin(root,env,install=a.action=='install');ksd=K.passwords(root);ki=K.pin(root,env)
        env.update(COMPOSE_PROJECT_NAME=project,ARES_STAND_NATS_PASSWORD=password,ARES_K01_PG_IMAGE=ki['image'],ARES_K01_SECRET_DIR=str(ksd),ARES_CONTROL_PG_IMAGE=pins['pg']['image'],ARES_CONTROL_SERVER_IMAGE=pins['server']['image'],ARES_CONTROL_ADMIN_IMAGE=pins['admin']['image'],ARES_CONTROL_SECRET_DIR=str(sd),ARES_CONTROL_CONFIG=str(cf),ARES_CONTROL_STOP_SECONDS=str(doc['docker_stop_seconds']))
        base=['docker','compose','--project-name',project,'--env-file',str(root/'stand.env'),'-f',str(P.REPO/'compose.stand.yaml'),'-f',str(P.REPO/'compose.stand-k01.yaml'),'-f',str(P.REPO/'compose.stand-control.yaml')]
        if doc['broker_policy'] is not None:base+=['-f',str(P.REPO/'compose.stand-control-nats.yaml')]
        base+=['--profile','operator','--profile','k01','--profile','control']
        def compose(*args,collect=False,timeout=180):return P.run(base+list(args),env=env,collect=collect,timeout=timeout,reason='stand_control.compose_failed')
        def one(service,*args):return compose('run','--rm','--no-deps','--pull','never','-T',service,*args,collect=True,timeout=300)
        def ns(register=False):
            for i in range(30):
                try:return P.strict_json(one('temporal-namespace','namespace-register' if register else 'namespace-verify'))
                except P.PilotError:
                    if i==29:raise
                    time.sleep(2)
        def check(service,key,required=False):
            raw=compose('ps','-a','-q',service,collect=True).decode().split()
            if not raw:need(not required,'container_missing');return None
            need(len(raw)==1 and re.fullmatch(r'[a-f0-9]{12,64}',raw[0]),'container_identity');cid=raw[0]
            def inspect(fmt):return P.strict_json(P.run(['docker','inspect',cid,'--format',fmt],env=env,collect=True))
            iid=pins[key]['id'] if key in pins else P.run(['docker','image','inspect',project+'-operator','--format','{{.Id}}'],env=env,collect=True).decode().strip()
            need(P.IMAGE_ID.fullmatch(iid) and inspect('{{json .Image}}')==iid and inspect('{{json .HostConfig.PortBindings}}') in (None,{}),'container_image_or_ports')
            nets={'temporal-db':{project+'_temporal-pg'},'temporal':{project+'_temporal-pg',project+'_temporal-control'},'stand-control':{project+'_k01',project+'_temporal-control'}|({project+'_stand'} if doc['broker_policy'] is not None else set())}
            need(set(inspect('{{json .NetworkSettings.Networks}}'))==nets[service],'container_network')
            expected={'temporal-db':[('volume',project+'_temporal-db-state','/var/lib/postgresql/data',True),('bind',str(sd/'admin'),'/run/temporal/admin',False)],'temporal':[('bind',str(sd/'runtime'),'/run/temporal/runtime',False),('bind',str(P.REPO/'deploy/temporal-stand.yaml'),'/etc/temporal/config/dynamicconfig/stand.yaml',False)],'stand-control':[('volume',project+'_runtime-state','/var/lib/ares',True),('bind',str(ksd/'app'),'/run/k01/app',False),('bind',str(cf),'/run/ares-control/config.json',False)]}
            if doc['broker_policy'] is not None:expected['stand-control'].append(('bind',str(sd/'nats'),'/run/temporal/nats',False))
            mounts=inspect('{{json .Mounts}}');actual=[(m.get('Type'),m.get('Name') if m.get('Type')=='volume' else m.get('Source'),m.get('Destination'),m.get('RW')) for m in mounts if m.get('Type') in ('volume','bind')]
            need(sorted(actual)==sorted(expected[service]) and all(m.get('Type') in ('bind','volume') or (service=='stand-control' and m.get('Type')=='tmpfs' and m.get('Destination')=='/tmp') for m in mounts),'container_mounts')
            if service=='stand-control':
                need(inspect('{{json .Config.User}}')=='65532:65532' and inspect('{{json .HostConfig.ReadonlyRootfs}}') is True,'control_user_or_rootfs')
                need(inspect('{{json .Config.Entrypoint}}')==['python','-m','ares_core.stand_temporal_compose'] and inspect('{{json .Config.Cmd}}')==['run'],'control_command')
            return cid
        def up(service,key):
            check(service,key);compose('up','--pull','never','--no-build','--detach','--wait','--wait-timeout','300','--no-recreate',service,timeout=360);check(service,key,True)
        def running(service):return bool(P.run(['docker','ps','--filter','label=com.docker.compose.project='+project,'--filter','label=com.docker.compose.service='+service,'--format','{{.ID}}'],env=env,collect=True).strip())
        def output(raw):sys.stdout.buffer.write(raw);sys.stdout.flush()
        receipt=root/'control-provisioned.json'
        if a.action=='install':
            P.run(['docker','image','inspect',project+'-operator','--format','{{.Id}}'],env=env,collect=True,reason='stand_control.operator_install_required');compose('config','--quiet');print('Pinned Temporal and PostgreSQL images validated.');return 0
        K.volume(project,'runtime-state',env);K.volume(project,'k01-data',env)
        if a.action in ('provision','resume-provision','verify-provision','start','status'):
            P.run([sys.executable,str(P.REPO/'scripts/stand-k01.py'),'status',str(root)],env=env,reason='stand_control.k01_not_verified',timeout=180)
        if a.action in ('provision','resume-provision'):
            need(not receipt.exists() and not receipt.is_symlink(),'already_provisioned')
            if a.action=='provision':
                names=P.run(['docker','volume','ls','--filter','name='+project+'_temporal-db-state','--format','{{.Name}}'],env=env,collect=True).decode().splitlines();need(project+'_temporal-db-state' not in names,'temporal_volume_not_fresh')
                up('temporal-db','pg');K.volume(project,'temporal-db-state',env);output(one('temporal-bootstrap'))
            else:
                # Explicit recovery only after bootstrap, BEFORE any SQL schema.
                # Existing project/container/volume pins are checked before querying.
                K.volume(project,'temporal-db-state',env);check('temporal-db','pg',True)
                need(running('temporal-db') and not check('temporal','server') and not check('stand-control','operator'),'resume_existing_server_or_db_unavailable')
                proof=P.strict_json(compose('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','temporal-bootstrap','-m','ares_core.stand_temporal_compose','verify-empty-bootstrap',collect=True,timeout=300))
                need(proof=={'temporal_database_roles':'verified','schema':'not_migrated','empty_bootstrap':True},'resume_not_empty')
            one('temporal-schema');up('temporal','server');n=ns(True)
            need(n['namespace']==doc['namespace'] and n['retention_seconds']==doc['retention_seconds'] and n['grpc_health']=='verified','namespace_identity')
            P.write_once(receipt,P.json_bytes({'project':project,'namespace':n,'images_digest':hashlib.sha256(P.json_bytes(pins)).hexdigest(),'config_digest':config_digest}));print('Persistent Temporal namespace provisioned; control start remains explicit.');return 0
        K.volume(project,'temporal-db-state',env)
        r=P.strict_json(P.read_file(receipt));need(r['project']==project and r['images_digest']==hashlib.sha256(P.json_bytes(pins)).hexdigest() and r['config_digest']==config_digest and r['namespace']['namespace']==doc['namespace'] and r['namespace']['retention_seconds']==doc['retention_seconds'],'receipt_identity')
        if a.action=='verify-provision':
            check('temporal-db','pg',True);check('temporal','server',True)
            need(running('temporal-db') and running('temporal') and ns()==r['namespace'],'namespace_changed')
            print('Persistent Temporal provisioning receipt and live namespace verified.');return 0
        if a.action=='start':
            need(not running('worker') and not running('k01-supervisor') and not running('stand-control-ci'),'existing_worker_must_be_stopped_by_owner')
            up('temporal-db','pg');up('temporal','server');need(ns()==r['namespace'],'namespace_changed')
            if doc['broker_policy'] is not None:need(running('nats'),'existing_broker_not_running')
            previous_running=running('stand-control');before=None
            check('stand-control','operator')
            if not previous_running:
                before=(P.strict_json(one('stand-control','status'))['control']['latest_recorded'] or {}).get('run_id')
            compose('up','--pull','never','--no-build','--detach','--no-recreate','stand-control');cid=check('stand-control','operator',True)
            deadline=time.monotonic()+180
            while True:
                try:
                    alive=P.strict_json(P.run(['docker','inspect',cid,'--format','{{json .State.Running}}'],env=env,collect=True))
                    local=P.strict_json(one('stand-control','status'))
                    observed=local['control']['latest_recorded'] or {}
                    if alive is True and local['temporal']==r['namespace'] and observed.get('recorded_polls',0)>=1 and observed.get('stopped') is False and observed.get('provider_mode')=='local_provider_unconfigured' and (previous_running or observed.get('run_id')!=before):break
                except P.PilotError:pass
                need(time.monotonic()<deadline,'control_not_ready');time.sleep(1)
            print('Private control service and fresh recorded poll verified; provider unconfigured.');return 0
        if a.action=='status':
            output(compose('ps','-a','--format','{{.Name}} {{.Service}} {{.State}} {{.Health}}','temporal-db','temporal','stand-control',collect=True))
            raw=one('stand-control','status');local=P.strict_json(raw)
            need(local['temporal']==r['namespace'] or local['temporal']=={'status':'unavailable'},'namespace_changed');output(raw);return 0
        if a.action=='stop':
            check('stand-control','operator',True);compose('stop','--timeout',str(doc['docker_stop_seconds']),'stand-control',timeout=doc['docker_stop_seconds']+30);print('Control stopped; Temporal, K01, NATS and all volumes retained.');return 0
        if a.action=='stop-services':
            need(not running('stand-control') and not running('stand-control-ci'),'control_must_be_stopped_by_owner');check('temporal','server',True);check('temporal-db','pg',True);compose('stop','temporal','temporal-db');print('Temporal services stopped; all project volumes retained.');return 0
    except (P.PilotError,OSError,ValueError,TypeError,KeyError,AttributeError) as e:
        print(str(e) if isinstance(e,P.PilotError) else 'stand_control.failed_closed',file=sys.stderr);return 1
    finally:
        if lock is not None:os.close(lock)
    return 1
if __name__=='__main__':raise SystemExit(main())
