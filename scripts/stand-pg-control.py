#!/usr/bin/env python3
"""Fresh owner-operated PostgreSQL authority and permanent parser services."""
import argparse,importlib.util,os,re,secrets,stat,sys
from pathlib import Path
from uuid import uuid4

SPEC=importlib.util.spec_from_file_location('stand_pilot_helpers',Path(__file__).with_name('stand-pilot.py'))
P=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(P)
ALLOW={'PATH','HOME','USER','LOGNAME','LANG','LC_ALL','DOCKER_CONFIG','XDG_RUNTIME_DIR'}
NAMES=('admin','migrate','app','observer')
CONFIG='pg-control-config.json'; IMAGE='pg-control-postgres-image.json'; OVERRIDE='pg-live-worker.yaml'
MAX_INT=9007199254740991
DIGEST=re.compile(r'(?:docker.io/library/|library/)?postgres@sha256:[a-f0-9]{64}\Z')
NUM=('max_jobs','parallel','expires_at_epoch','deadline','timeout','model_calls','tool_calls')

def need(ok,reason):P.need(ok,'stand_pg_control.'+reason)

def credentials(root,create=False):
    d=root/'pg-control-secrets'
    if create and not os.path.lexists(d):d.mkdir(mode=0o700)
    P.private_dir(d)
    for name in NAMES:
        f=d/name
        if create and not os.path.lexists(f):P.write_once(f,(secrets.token_hex(32)+'\n').encode(),mode=0o444)
        need(stat.S_IMODE(f.lstat().st_mode)==0o444 and re.fullmatch(rb'[a-f0-9]{64}\n',P.read_file(f,private=False,maxbytes=65)) is not None,'credential')
    need(len({P.read_file(d/n,private=False,maxbytes=65) for n in NAMES})==len(NAMES),'distinct_credentials')
    return d

def k01_observer(root,create=False):
    d=root/'k01-secrets';P.private_dir(d);f=d/'observer'
    if create and not os.path.lexists(f):P.write_once(f,(secrets.token_hex(32)+'\n').encode(),mode=0o444)
    need(stat.S_IMODE(f.lstat().st_mode)==0o444 and re.fullmatch(rb'[a-f0-9]{64}\n',P.read_file(f,private=False,maxbytes=65)),'k01_observer_credential')
    need(len({P.read_file(d/n,private=False,maxbytes=65) for n in NAMES})==len(NAMES),'distinct_k01_credentials')
    return d

def checked(doc,project):
    need(type(doc) is dict and {'project','binding_id',*NUM}<=set(doc)<={'project','binding_id',*NUM,'max_provider_handoffs','retirement_approved'} and doc['project']==project and P.UUID.fullmatch(doc['binding_id']),'configuration')
    need(all(type(doc[k]) is int and 0<doc[k]<=MAX_INT for k in NUM),'capacity')
    need(type(doc.get('max_provider_handoffs',MAX_INT)) is int and 0<doc.get('max_provider_handoffs',MAX_INT)<=MAX_INT,'provider_handoff_budget')
    need(type(doc.get('retirement_approved',False)) is bool,'retirement_approval')
    need(doc['parallel']<=min(12,doc['max_jobs']) and doc['expires_at_epoch']<=MAX_INT//1000 and doc['deadline']<=86400 and doc['timeout']+25<doc['deadline'] and doc['model_calls']<=120 and doc['tool_calls']<=240,'capacity')
    return doc

def worker_command(d):
    return ['run','--approve-live-neuraldeep','--approve-provisional-publication','--deadline',str(d['deadline']),'--model-calls',str(d['model_calls']),'--tool-calls',str(d['tool_calls']),'--parallel',str(d['parallel']),'--poll-seconds','1']

def config(root,project,args):
    f=root/CONFIG
    if args.action=='init':
        requested={k:getattr(args,k) for k in NUM}
        if args.max_provider_handoffs is not None:requested['max_provider_handoffs']=args.max_provider_handoffs
        if args.approve_expired_provisional_retirement:requested['retirement_approved']=True
        old=P.strict_json(P.read_file(f)) if os.path.lexists(f) else None
        d=checked({'project':project,'binding_id':old['binding_id'] if old else str(uuid4()),**requested},project)
        need(old is None or old==d,'configuration_changed')
        P.write_once(f,P.json_bytes(d))
        # Compose accepts JSON as YAML. Only exact closed numeric configuration,
        # no host-supplied shell/endpoint/environment and no secret in this file.
        override={'services':{'pg-control-scan':{'restart':'unless-stopped'},
                    'pg-live-parser':{'restart':'unless-stopped','command':worker_command(d),'stop_grace_period':str(d['deadline']+30)+'s'}}}
        P.write_once(root/OVERRIDE,P.json_bytes(override))
        credentials(root,True);k01_observer(root,True)
        return d
    d=checked(P.strict_json(P.read_file(f)),project)
    expect={'services':{'pg-control-scan':{'restart':'unless-stopped'},
                    'pg-live-parser':{'restart':'unless-stopped','command':worker_command(d),'stop_grace_period':str(d['deadline']+30)+'s'}}}
    need(P.strict_json(P.read_file(root/OVERRIDE))==expect,'worker_override_changed')
    return d

def parse(argv=None):
    cli=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);sub=cli.add_subparsers(dest='action',required=True)
    for action in ('init','provision','provision-embedding','provision-search','start-search','start-scan','start','status','readiness','stop','logs','export'):
        q=sub.add_parser(action,allow_abbrev=False);q.add_argument('installation',type=Path)
        if action=='init':
            for k in NUM:q.add_argument('--'+k.replace('_','-'),type=int,required=True)
            q.add_argument('--max-provider-handoffs',type=int)
            q.add_argument('--approve-expired-provisional-retirement',action='store_true')
            q.add_argument('--approve-fresh-postgres-control',action='store_true',required=True)
        if action in ('provision','start'):q.add_argument('--approve-live-neuraldeep',action='store_true',required=True)
        if action=='provision-embedding':q.add_argument('--approve-live-embedding',action='store_true',required=True)
        if action=='provision-search':
            q.add_argument('--catalog',type=Path,required=True);q.add_argument('--catalog-sha256',required=True)
            q.add_argument('--approve-public-query-egress',action='store_true',required=True)
        if action=='start':q.add_argument('--approve-provisional-publication',action='store_true',required=True)
        if action=='stop':q.add_argument('--approve',action='store_true',required=True)
        if action=='export':
            q.add_argument('--approve-local-export',action='store_true',required=True)
            q.add_argument('--include-k01',action='store_true');q.add_argument('--overlay-only',action='store_true')
            for k in ('max-candidates','max-k01-releases','max-total-bytes'):q.add_argument('--'+k,type=int,required=True)
    return cli.parse_args(argv)

def main(argv=None):
    a=parse(argv);root=a.installation
    try:
        key=None
        if a.action in ('provision','provision-embedding'):
            key=sys.stdin.buffer.read(4097)
            need(0<len(key)<=4096 and re.fullmatch(rb'[!-~]+\n?',key),'provider_key')
        project,password=P.installation(root)
        d=config(root,project,a)
        if a.action=='init':print('PostgreSQL control plan recorded; fresh binding remains explicit.');return 0
        sd=credentials(root)
        env={k:v for k,v in os.environ.items() if k in ALLOW};P.engine(env)
        # Reuse the separately verified exact PostgreSQL K01 image, never
        # resolve a moving tag on a restart.
        image=P.strict_json(P.read_file(root/'k01-postgres-image.json'))
        need(type(image) is dict and set(image)=={'image','id'} and DIGEST.fullmatch(image['image']) and P.IMAGE_ID.fullmatch(image['id']),'image_pin')
        if a.action=='provision':P.write_once(root/IMAGE,P.json_bytes(image))
        need(P.strict_json(P.read_file(root/IMAGE))==image,'image_pin')
        need(P.run(['docker','image','inspect',image['image'],'--format','{{.Id}}'],env=env,collect=True).decode().strip()==image['id'],'image_changed')
        kd=k01_observer(root)
        need(stat.S_IMODE((kd/'app').lstat().st_mode)==0o444 and re.fullmatch(rb'[a-f0-9]{64}\n',P.read_file(kd/'app',private=False,maxbytes=65)),'k01_app_credential')
        env.update(COMPOSE_PROJECT_NAME=project,ARES_STAND_NATS_PASSWORD=password,ARES_PG_CONTROL_IMAGE=image['image'],ARES_PG_CONTROL_SECRET_DIR=str(sd),
                   ARES_K01_PG_IMAGE=image['image'],ARES_K01_SECRET_DIR=str(kd))
        base=['docker','compose','--project-name',project,'--env-file',str(root/'stand.env'),'-f',str(P.REPO/'compose.stand.yaml'),'-f',str(P.REPO/'compose.stand-pg-control.yaml'),'-f',str(P.REPO/'compose.stand-pg-live.yaml'),'-f',str(P.REPO/'compose.stand-k01.yaml'),'-f',str(P.REPO/'compose.stand-pg-live-k01.yaml'),'-f',str(P.REPO/'compose.stand-pg-results.yaml'),'-f',str(root/OVERRIDE),'--profile','operator','--profile','pg-control','--profile','pg-live']
        embedding_path=root/'pg-live-embedding.json';embedding=None
        if os.path.lexists(embedding_path):
            embedding=P.strict_json(P.read_file(embedding_path))
            need(embedding=={'project':project,'configured':True,'authority':'postgresql','dimensions':2560,'model':'qwen3-embedding-4b','request_shape':'neuraldeep-documented-minimal-v1','model_revision':'neuraldeep-minimal-2560-v2'},'embedding_receipt')
        search_path=root/'pg-live-search.json'; search=None
        if os.path.lexists(search_path):
            search=P.strict_json(P.read_file(search_path))
            need(type(search) is dict and set(search)=={'project','catalog_sha256','policy_digest','settings_sha256','image_id'} and search['project']==project
                 and all(P.SHA256.fullmatch(search[k]) for k in ('catalog_sha256','policy_digest','settings_sha256')) and P.IMAGE_ID.fullmatch(search['image_id']),'search_receipt')
        if a.action=='provision-search' or search is not None:
            if a.action=='provision-search':
                P.search_catalog(a.catalog,a.catalog_sha256)
                need(search is None or search['catalog_sha256']==a.catalog_sha256,'search_catalog_changed')
            settings,settings_sha=P.search_settings(root,create=a.action=='provision-search')
            env['ARES_SEARXNG_CONFIG_DIR']=str(settings)
            base[base.index('--profile'):base.index('--profile')]=['-f',str(P.REPO/'compose.stand-pg-live-search.yaml')]
            base+=['--profile','search']
            if search is not None:need(settings_sha==search['settings_sha256'] and P.search_image(env)==search['image_id'],'search_identity_changed')
        if a.action=='export':
            ex=root/'exports'
            if not os.path.lexists(ex):
                ex.mkdir(mode=0o700);os.chown(ex,65532,65532)
            es=ex.lstat();need(stat.S_ISDIR(es.st_mode) and not ex.is_symlink() and (es.st_uid,es.st_gid,stat.S_IMODE(es.st_mode))==(65532,65532,0o700),'export_private_directory')
            env['ARES_PG_EXPORT_DIR']=str(ex)
            additions=['-f',str(P.REPO/'compose.stand-pg-export.yaml')]
            if a.include_k01:additions+=['-f',str(P.REPO/'compose.stand-pg-export-k01.yaml')]
            base[base.index('--profile'):base.index('--profile')]=additions;base+=['--profile','pg-export']
        if d.get('retirement_approved'):
            base[base.index('--profile'):base.index('--profile')]=['-f',str(P.REPO/'compose.stand-pg-retirement.yaml')]
        active_override=root/'pg-live-worker-active.yaml'
        command=worker_command(d)+(['--enable-live-embedding'] if embedding is not None else [])+(['--enable-public-search'] if search is not None else [])
        command+=['--approve-independent-review','--approve-provisional-normalization-draft','--approve-provisional-taxonomy-draft','--approve-provisional-chain-preview']
        active_doc={'services':{'pg-live-parser':{'command':command}}}
        if a.action=='start':P.write_once(active_override,P.json_bytes(active_doc))
        if os.path.lexists(active_override):
            need(P.strict_json(P.read_file(active_override))==active_doc,'active_worker_features_changed')
            base[base.index('--profile'):base.index('--profile')]=['-f',str(active_override)]
        def compose(*args,collect=False,input_bytes=None,timeout=None):
            return P.run(base+list(args),env=env,collect=collect,input_bytes=input_bytes,timeout=timeout,reason='stand_pg_control.compose_failed')
        def one(service,*args,input_bytes=None):
            return compose('run','--rm','--no-deps','--pull','never','-T',service,*args,collect=True,input_bytes=input_bytes,timeout=180)
        def output(raw):sys.stdout.buffer.write(raw);sys.stdout.flush()
        def state(service):return P.service_state(project,service,env)
        def no_legacy():
            need(all(state(s)['state'] not in {'running','restarting','ambiguous','paused'} for s in ('stand-control','worker','live-parser','k01-supervisor','stand-control-ci')),'legacy_owner_running')
        def inspect_db(required=False):
            ids=compose('ps','-a','-q','pg-control-db',collect=True).decode().split()
            if not ids:need(not required,'database_missing');return
            need(len(ids)==1 and re.fullmatch(r'[0-9a-f]{12,64}',ids[0]),'database_container')
            def inspect(fmt):return P.strict_json(P.run(['docker','inspect',ids[0],'--format',fmt],env=env,collect=True))
            need(inspect('{{json .Image}}')==image['id'] and inspect('{{json .HostConfig.PortBindings}}') in (None,{}),'database_image_or_ports')
            mounts=inspect('{{json .Mounts}}')
            expected=[('volume',project+'_pg-control-data','/var/lib/postgresql/data',True),('bind',str(sd/'admin'),'/run/pg-control/admin',False)]
            actual=[(m.get('Type'),m.get('Name') if m.get('Type')=='volume' else m.get('Source'),m.get('Destination'),m.get('RW')) for m in mounts]
            need(sorted(actual)==sorted(expected),'database_mounts')
            need(set(inspect('{{json .NetworkSettings.Networks}}'))=={project+'_pg-control'},'database_network')
        def verify_volume(name):
            for label,wanted in [('com.docker.compose.project',project),('com.docker.compose.volume',name)]:
                actual=P.run(['docker','volume','inspect',project+'_'+name,'--format','{{ index .Labels "'+label+'" }}'],env=env,collect=True).decode().strip()
                need(actual==wanted,'volume_identity')
        def start_db():
            inspect_db();compose('up','--pull','never','--no-build','--detach','--wait','--wait-timeout','180','--no-recreate','pg-control-db');inspect_db(True);verify_volume('pg-control-data')
        def read_ready():
            inspect_db(True);need(state('k01-db')['running'],'k01_database_not_running')
            return compose('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','pg-live-admin','-m','ares_core.stand_pg_readiness',collect=True,timeout=180)
        def verify_private_service(service,networks,binds,command=None,readonly_state=False):
            ids=compose('ps','-a','-q',service,collect=True).decode().split()
            need(len(ids)==1 and re.fullmatch(r'[0-9a-f]{12,64}',ids[0]),'private_service_identity')
            def inspect(fmt):return P.strict_json(P.run(['docker','inspect',ids[0],'--format',fmt],env=env,collect=True))
            labels=inspect('{{json .Config.Labels}}');need(labels.get('com.docker.compose.project')==project and labels.get('com.docker.compose.service')==service,'private_service_identity')
            iid=P.run(['docker','image','inspect',project+'-operator','--format','{{.Id}}'],env=env,collect=True).decode().strip()
            need(inspect('{{json .Image}}')==iid and inspect('{{json .Config.User}}')=='65532:65532'
                 and inspect('{{json .HostConfig.ReadonlyRootfs}}') is True and inspect('{{json .HostConfig.PortBindings}}') in (None,{}),'private_service_identity')
            need(set(inspect('{{json .NetworkSettings.Networks}}'))=={project+'_'+n for n in networks},'private_service_network')
            mounts=inspect('{{json .Mounts}}');actual={(m.get('Source'),m.get('Destination'),m.get('RW')) for m in mounts if m.get('Type')=='bind'}
            need(actual==set(binds),'private_service_mounts')
            data=[m for m in mounts if m.get('Type')=='volume']
            need(len(data)==1 and data[0].get('Name')==project+'_runtime-state' and data[0].get('Destination')=='/var/lib/ares' and data[0].get('RW') is (not readonly_state),'private_service_state')
            if command is not None:need(inspect('{{json .Config.Cmd}}')==command,'private_service_command')
        def scan_start():
            no_legacy();need(state('snapshot-anchor')['running'],'snapshot_anchor_required')
            output(read_ready())
            output(one('pg-results-setup'))
            compose('up','--pull','never','--no-build','--detach','--wait','--wait-timeout','180','--no-recreate','pg-control-scan','pg-results-publisher')
            need(state('pg-control-scan')['running'] and state('pg-results-publisher')['running'],'scanner_or_results_not_running')
            verify_private_service('pg-control-scan',('pg-control',),[(str(sd/'app'),'/run/pg-control/app',False)],['run','--poll-seconds','2'],readonly_state=True)
            verify_private_service('pg-results-publisher',('pg-control','k01'),[(str(sd/'observer'),'/run/pg-control/observer',False),(str(kd/'observer'),'/run/k01/observer',False)])
            if d.get('retirement_approved'):
                compose('up','--pull','never','--no-build','--detach','--wait','--wait-timeout','180','--no-recreate','pg-retirement-publisher')
                need(state('pg-retirement-publisher')['running'],'retirement_not_running')
                verify_private_service('pg-retirement-publisher',('pg-control',),[(str(sd/'app'),'/run/pg-control/app',False)],['run','--approve-expired-provisional-retirement','--poll-seconds','2'])
        no_legacy();verify_volume('runtime-state');compose('config','--quiet')
        if a.action=='provision':
            # No external transport or collector can run during fresh binding.
            need(not any(state(s)['running'] for s in ('vector','ingress','pg-control-scan','pg-live-parser')),'fresh_or_quiescent_required')
            start_db()
            output(one('pg-control-setup'))
            output(one('pg-control-bind','--binding-id',d['binding_id'],'--max-jobs',str(d['max_jobs']),'--max-parallel',str(d['parallel']),'--expires',str(d['expires_at_epoch']),'--approve-fresh-postgres-control'))
            output(one('pg-live-admin','provision','--approve-live-neuraldeep','--timeout',str(d['timeout']),'--expires-at-epoch',str(d['expires_at_epoch']),'--max-provider-handoffs',str(d.get('max_provider_handoffs',MAX_INT)),input_bytes=key));key=None
            output(one('pg-live-admin','approve-independent-review-route','--expires-at-epoch',str(d['expires_at_epoch']),'--approve-independent-raw-review'))
            for domain in ('normalization','taxonomy'):
                output(one('pg-live-admin','approve-derived','--domain',domain,'--expires-at-epoch',str(d['expires_at_epoch']),'--approve-derived-egress'))
            output(one('pg-live-admin','approve-neutral-provisional-normalization-draft-route','--expires-at-epoch',str(d['expires_at_epoch']),'--approve-provisional-derived-draft'))
            output(one('pg-live-admin','approve-neutral-provisional-taxonomy-draft-route','--expires-at-epoch',str(d['expires_at_epoch']),'--approve-provisional-derived-draft'))
            if d.get('retirement_approved'):output(one('pg-retirement-publisher','approve','--approve-expired-provisional-retirement'))
            output(read_ready());return 0
        if a.action=='provision-embedding':
            need(not state('pg-live-parser')['running'] and (not os.path.lexists(active_override) or embedding is not None),'fresh_worker_required')
            result=one('pg-live-admin','provision-embedding','--approve-live-embedding','--expires-at-epoch',str(d['expires_at_epoch']),'--timeout-seconds',str(d['timeout']),'--lease-seconds',str(d['deadline']),input_bytes=key);key=None
            r=P.strict_json(result);expected={'configured':True,'authority':'postgresql','dimensions':2560,'model':'qwen3-embedding-4b','request_shape':'neuraldeep-documented-minimal-v1','model_revision':'neuraldeep-minimal-2560-v2'}
            need(all(r.get(k)==v for k,v in expected.items()),'embedding_policy_receipt')
            P.write_once(embedding_path,P.json_bytes({'project':project,**expected}));output(result);return 0
        if a.action=='provision-search':
            need(not state('pg-live-parser')['running'] and (not os.path.lexists(active_override) or search is not None),'fresh_worker_required')
            raw=P.read_file(a.catalog,maxbytes=65536)
            image_id=P.search_image(env,pull=True)
            result=one('pg-live-admin','provision-search','--approve-public-query-egress','--catalog-sha256',a.catalog_sha256,'--expires-at-epoch',str(d['expires_at_epoch']),input_bytes=raw)
            doc=P.strict_json(result);need(type(doc) is dict and P.SHA256.fullmatch(doc['policy_digest']),'search_policy_receipt')
            P.write_once(search_path,P.json_bytes({'project':project,'catalog_sha256':a.catalog_sha256,'policy_digest':doc['policy_digest'],'settings_sha256':settings_sha,'image_id':image_id}))
            output(result);return 0
        if a.action=='start-search':
            need(search is not None,'search_unconfigured')
            P.search_container(project,env,compose,search)
            compose('up','--pull','never','--no-build','--detach','--wait','--wait-timeout','180','--no-recreate','searxng')
            P.search_container(project,env,compose,search,require=True,healthy=True);print('Private SearXNG started.');return 0
        if a.action=='export':
            args=['--output-dir','/run/ares-export','--approve-local-export','--max-candidates',str(a.max_candidates),'--max-k01-releases',str(a.max_k01_releases),'--max-total-bytes',str(a.max_total_bytes)]
            if a.overlay_only:args.append('--overlay-only')
            if a.include_k01:args.append('--include-k01')
            output(one('pg-live-export',*args));print('Private owner export saved under installation/exports.');return 0
        if a.action=='readiness':output(read_ready());return 0
        if a.action=='start-scan':scan_start();return 0
        if a.action=='start':
            scan_start();output(one('pg-live-admin','status'))
            if search is not None:P.search_container(project,env,compose,search,require=True,healthy=True)
            compose('up','--pull','never','--no-build','--detach','--wait','--wait-timeout','180','--no-recreate','pg-live-parser')
            need(state('pg-live-parser')['running'],'parser_not_running')
            verify_private_service('pg-live-parser',('pg-control','pg-live-provider-egress','k01',*(['parser-search'] if search is not None else [])),
                                   [(str(sd/'app'),'/run/pg-control/app',False),(str(kd/'app'),'/run/k01/app',False)],command)
            print('PostgreSQL scanner and provisional Parser worker started; semantic downstream authority is separate.');return 0
        if a.action=='status':
            inspect_db(True)
            print(P.json_bytes({s:state(s) for s in ('pg-control-db','pg-control-scan','pg-live-parser','pg-results-publisher',*(['pg-retirement-publisher'] if d.get('retirement_approved') else []))}).decode(),end='',flush=True)
            output(one('pg-live-admin','status'));return 0
        if a.action=='logs':
            output(compose('logs','--no-color','--tail','50','pg-control-scan','pg-live-parser','pg-results-publisher',*(['pg-retirement-publisher'] if d.get('retirement_approved') else []),collect=True,timeout=30));return 0
        if a.action=='stop':
            compose('stop','--timeout',str(d['deadline']+30),'pg-live-parser','pg-control-scan','pg-results-publisher',*(['pg-retirement-publisher'] if d.get('retirement_approved') else []))
            need(not state('pg-live-parser')['running'] and not state('pg-control-scan')['running'] and not state('pg-results-publisher')['running'] and (not d.get('retirement_approved') or not state('pg-retirement-publisher')['running']),'worker_stop')
            if search is not None and state('searxng')['running']:
                P.search_container(project,env,compose,search,require=True);compose('stop','searxng')
            print('PostgreSQL workers stopped; databases and queue retained.');return 0
    except (P.PilotError,OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
        print(str(exc) if isinstance(exc,P.PilotError) else 'stand_pg_control.failed_closed',file=sys.stderr);return 1
    return 1
if __name__=='__main__':raise SystemExit(main())
