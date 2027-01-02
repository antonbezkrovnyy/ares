"""Private persistent Temporal/K01 control composition. No default provider."""
from __future__ import annotations
import asyncio,os,re,signal,stat,sys
from dataclasses import fields
from datetime import timedelta
from pathlib import Path
from google.protobuf.duration_pb2 import Duration
from temporalio.api.workflowservice.v1 import RegisterNamespaceRequest,DescribeNamespaceRequest
from temporalio.client import Client
from temporalio.service import RPCError,RPCStatusCode
from .contracts import canonical_json,load_json
from .nats_transport import DeliveryPolicy
from .stand_control import PollLimits,run_control,status,StandControlPollError
from .stand_control_backend import ControlLimits
from .stand_supervisor_compose import ROOT,prepare_environment,bind
from .runtime_stand import StandError
CONFIG=Path('/run/ares-control/config.json')
ADDRESS='temporal:7233'
FORMAT='ares.stand.control.config/1'
SECRET_DIR=Path('/run/temporal')
class TemporalComposeError(ValueError):pass

def need(ok,reason):
    if not ok:raise TemporalComposeError('stand_temporal_compose.'+reason)
def _file(path,maximum):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        i=os.fstat(f.fileno());need(stat.S_ISREG(i.st_mode) and i.st_nlink==1 and stat.S_IMODE(i.st_mode)==0o444 and 0<i.st_size<=maximum,'private_mount')
        data=f.read(maximum+1);need(len(data)==i.st_size,'private_mount');return data

def _secret(name):
    need(name in {'admin','runtime','nats'},'credential_kind')
    raw=_file(SECRET_DIR/name,65)
    need(re.fullmatch(rb'[a-f0-9]{48}\n' if name=='nats' else rb'[a-f0-9]{64}\n',raw) is not None,'credential_format')
    return raw[:-1].decode('ascii')
def _dsn(name,db='postgres'):
    from psycopg.conninfo import make_conninfo
    return make_conninfo(host='temporal-db',port=5432,dbname=db,user='temporal_admin' if name=='admin' else 'temporal',password=_secret(name),connect_timeout=8)

def configured(*,broker_credentials=True):
    doc=load_json(_file(CONFIG,65536));keys={'format','project','namespace','retention_seconds','poll_limits','control_limits','docker_stop_seconds','broker_policy'}
    need(type(doc) is dict and set(doc)==keys and doc['format']==FORMAT and re.fullmatch(r'ares-stand-[a-f0-9]{16}',doc['project']) is not None and doc['namespace']=='ares-control-'+doc['project'],'config')
    need(type(doc['retention_seconds']) is int and 86400<=doc['retention_seconds']<=2**31-1,'retention')
    pl=PollLimits(**doc['poll_limits']);cl=ControlLimits(**doc['control_limits'])
    need(type(doc['docker_stop_seconds']) is int and doc['docker_stop_seconds']>cl.activity_timeout_seconds+90,'stop_timeout')
    policy=doc['broker_policy']
    if policy is not None:
        need(type(policy) is dict and set(policy)=={f.name for f in fields(DeliveryPolicy)} and pl.publish_limit>0,'broker_policy')
        bp=DeliveryPolicy(**policy);url='nats://ares:'+_secret('nats')+'@nats:4222' if broker_credentials else None
    else:
        need(pl.publish_limit==0,'broker_policy');bp=None;url=None
    return doc,pl,cl,bp,url

def bootstrap():
    """Explicit fresh cluster only. Never rerun partial provisioning implicitly."""
    import psycopg
    from psycopg import sql
    with psycopg.connect(_dsn('admin'),autocommit=True) as db:
        need(db.execute('SELECT current_user,current_database()').fetchone()==('temporal_admin','postgres'),'admin_identity')
        need(db.execute("SELECT 1 FROM pg_roles WHERE rolname='temporal'").fetchone() is None,'cluster_not_fresh')
        need(db.execute("SELECT 1 FROM pg_database WHERE datname IN ('temporal','temporal_visibility')").fetchone() is None,'cluster_not_fresh')
        db.execute(sql.SQL('CREATE ROLE temporal LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD {}').format(sql.Literal(_secret('runtime'))))
        for name in ('temporal','temporal_visibility'):
            db.execute(sql.SQL('CREATE DATABASE {} OWNER temporal').format(sql.Identifier(name)))
            db.execute(sql.SQL('REVOKE ALL ON DATABASE {} FROM PUBLIC').format(sql.Identifier(name)))
        need(db.execute("SELECT count(*) FROM pg_database d JOIN pg_roles r ON d.datdba=r.oid WHERE d.datname IN ('temporal','temporal_visibility') AND r.rolname='temporal'").fetchone()==(2,),'database_owner')
    for name in ('temporal','temporal_visibility'):
        with psycopg.connect(_dsn('runtime',name)) as db:
            need(db.execute('SELECT current_user,current_database()').fetchone()==('temporal',name),'runtime_identity')
            need(db.execute("SELECT rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls FROM pg_roles WHERE rolname=current_user").fetchone()==(False,False,False,False,False),'runtime_role')
    return {'temporal_database_roles':'verified','schema':'not_migrated'}

def verify_empty_bootstrap():
    """Read-only proof for an interrupted bootstrap before any schema migration."""
    import psycopg
    with psycopg.connect(_dsn('admin')) as db:
        db.execute('SET TRANSACTION READ ONLY')
        need(db.execute('SELECT current_user,current_database()').fetchone()==('temporal_admin','postgres'),'admin_identity')
        need(db.execute("SELECT rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls,rolinherit FROM pg_roles WHERE rolname='temporal'").fetchone()==(True,False,False,False,False,False,False),'runtime_role')
        need(db.execute("SELECT d.datname,r.rolname FROM pg_database d JOIN pg_roles r ON d.datdba=r.oid WHERE d.datname IN ('temporal','temporal_visibility') ORDER BY d.datname").fetchall()==[('temporal','temporal'),('temporal_visibility','temporal')],'database_owner')
        need(db.execute("SELECT count(*) FROM pg_database d CROSS JOIN LATERAL aclexplode(d.datacl) a WHERE d.datname IN ('temporal','temporal_visibility') AND a.grantee=0").fetchone()==(0,),'database_public_acl')
    for name in ('temporal','temporal_visibility'):
        with psycopg.connect(_dsn('runtime',name)) as db:
            db.execute('SET TRANSACTION READ ONLY')
            need(db.execute('SELECT current_user,current_database()').fetchone()==('temporal',name),'runtime_identity')
            need(db.execute("SELECT nspname FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema') AND nspname !~ '^pg_' ORDER BY nspname").fetchall()==[('public',)],'resume_not_empty')
            for table,column in (('pg_class','relnamespace'),('pg_proc','pronamespace'),('pg_type','typnamespace')):
                need(db.execute('SELECT count(*) FROM '+table+' x JOIN pg_namespace n ON n.oid=x.'+column+" WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_'").fetchone()==(0,),'resume_not_empty')
            need(db.execute("SELECT extname FROM pg_extension ORDER BY extname").fetchall()==[('plpgsql',)],'resume_not_empty')
    return {'temporal_database_roles':'verified','schema':'not_migrated','empty_bootstrap':True}

async def verified_client(doc,*,register=False):
    client=await asyncio.wait_for(Client.connect(ADDRESS,namespace=doc['namespace']),timeout=15)
    need(await client.service_client.check_health(timeout=timedelta(seconds=5)),'grpc_health')
    req=DescribeNamespaceRequest(namespace=doc['namespace'])
    try:desc=await client.workflow_service.describe_namespace(req,timeout=timedelta(seconds=5))
    except RPCError as e:
        need(register and e.status==RPCStatusCode.NOT_FOUND,'namespace_missing')
        try:await client.workflow_service.register_namespace(RegisterNamespaceRequest(namespace=doc['namespace'],workflow_execution_retention_period=Duration(seconds=doc['retention_seconds'])),timeout=timedelta(seconds=10))
        except RPCError as registered:
            # Exact namespace readback only, never update retention or replace.
            if registered.status not in (RPCStatusCode.ALREADY_EXISTS,RPCStatusCode.DEADLINE_EXCEEDED,RPCStatusCode.UNAVAILABLE):raise
        deadline=asyncio.get_running_loop().time()+30
        while True:
            try:desc=await client.workflow_service.describe_namespace(req,timeout=timedelta(seconds=5));break
            except RPCError as missing:
                need(missing.status==RPCStatusCode.NOT_FOUND and asyncio.get_running_loop().time()<deadline,'namespace_missing')
                await asyncio.sleep(.5)
    ttl=desc.config.workflow_execution_retention_ttl
    need(desc.namespace_info.name==doc['namespace'] and bool(desc.namespace_info.id) and ttl.seconds==doc['retention_seconds'] and ttl.nanos==0,'namespace_identity')
    return client,{'namespace':doc['namespace'],'id':desc.namespace_info.id,'retention_seconds':ttl.seconds,'grpc_health':'verified'}

async def run_standard(doc,pl,cl,bp,url):
    prepare_environment()
    client,ns=await verified_client(doc)
    stop=asyncio.Event();loop=asyncio.get_running_loop()
    for sig in (signal.SIGINT,signal.SIGTERM):loop.add_signal_handler(sig,stop.set)
    print(canonical_json({'temporal':ns,'provider_mode':'local_provider_unconfigured','dispatch_authorized':False}).decode(),flush=True)
    return await run_control(root=ROOT,client=client,poll_limits=pl,control_limits=cl,stop=stop,broker_policy=bp,broker_url=url,verify_context=bind)

def main(argv=None):
    a=list(sys.argv[1:] if argv is None else argv)
    try:
        need(len(a)==1,'command');cmd=a[0]
        if cmd=='bootstrap':result=bootstrap()
        elif cmd=='verify-empty-bootstrap':result=verify_empty_bootstrap()
        else:
            doc,pl,cl,bp,url=configured(broker_credentials=cmd=='run')
            if cmd in ('namespace-register','namespace-verify'):
                _,result=asyncio.run(verified_client(doc,register=cmd=='namespace-register'))
            elif cmd=='run':result=asyncio.run(run_standard(doc,pl,cl,bp,url))
            elif cmd=='status':
                prepare_environment();local=status(ROOT)
                try:_,ns=asyncio.run(verified_client(doc))
                except Exception:ns={'status':'unavailable'}
                result={'control':local,'temporal':ns,'provider_mode':'local_provider_unconfigured'}
            else:raise TemporalComposeError('stand_temporal_compose.command')
        print(canonical_json(result).decode(),flush=True);return 0
    except StandControlPollError as e:print(canonical_json({'error':'stand_temporal_compose.failed_closed','phase':e.phase,'error_class':e.error_class}).decode(),flush=True);return 1
    except StandError as e:print(canonical_json({'error':'stand.busy' if str(e)=='stand.busy' else 'stand_temporal_compose.failed_closed'}).decode(),flush=True);return 1
    except TemporalComposeError as e:print(canonical_json({'error':str(e)}).decode(),flush=True);return 1
    except Exception:print('{"error":"stand_temporal_compose.failed_closed"}',flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
