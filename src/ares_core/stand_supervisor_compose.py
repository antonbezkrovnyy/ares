"""Private Compose supervisor authority; no production provider in this image path."""
import hashlib,os,sys
from .contracts import canonical_json
from .knowledge_registry import PostgreSQLKnowledgeRegistry
from .runtime_stand import RuntimeStand,StandError
from .stand_knowledge_backend import DSN_ENV,_policy
from .stand_learning_supervisor import LearningSupervisor
from .stand_pg_compose import ROOT,SCHEMA,dsn,verify_app,dedicated
from .stand_research import StandResearch

class SupervisorComposeError(ValueError):pass

def need(ok,reason):
    if not ok:raise SupervisorComposeError('stand_supervisor_compose.'+reason)

def prepare_environment():
    # No ambient DSN or provider credential forwarding. The only configured
    # connection is the exact private K01 restricted app role.
    os.environ[DSN_ENV]=dsn('app');verify_app()

def bind(stand):
    p=_policy(stand);need(p is not None and p['schema']==SCHEMA and p['state']=='active','binding_inactive')
    dedicated(stand)
    with StandResearch(stand) as svc:
        need(isinstance(svc.registry,PostgreSQLKnowledgeRegistry),'backend')

def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    try:
        need(bool(args),'command');cmd=args[0]
        # Read policy bytes exactly once from stdin, never environment/argv.
        body=None
        if cmd=='approve-stdin':
            need(len(args)==3 and args[2]=='--approve-synthetic-supervision','approval_required')
            body=sys.stdin.buffer.read(2*1024*1024+1)
            need(0<len(body)<=2*1024*1024 and hashlib.sha256(body).hexdigest()==args[1],'policy_digest')
        elif cmd=='revoke':need(args==['revoke','--approve'],'approval_required')
        else:need(args in (['status'],['run']),'command')
        prepare_environment()
        with RuntimeStand.open(ROOT) as stand:
            bind(stand);svc=LearningSupervisor(stand)
            if cmd=='approve-stdin':result=svc.approve(body,args[1],authorize=True)
            elif cmd=='revoke':result=svc.revoke(authorize=True)
            else:result=svc.status()
        print(canonical_json({'supervisor':result,'this_invocation_dispatch_authorized':False,'provider_mode':'local_provider_unconfigured'}).decode(),flush=True)
        # Deliberately never invoke a provider from the standard service.
        # The separate CI overlay supplies its own isolated finite test peer.
        return 0
    except StandError as e:
        print(canonical_json({'error':'stand.busy' if str(e)=='stand.busy' else 'stand_supervisor_compose.failed_closed'}).decode(),flush=True);return 1
    except SupervisorComposeError as e:
        print(canonical_json({'error':str(e)}).decode(),flush=True);return 1
    except Exception:
        print('{"error":"stand_supervisor_compose.failed_closed"}',flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
