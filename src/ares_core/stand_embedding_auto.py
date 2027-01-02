"""Explicit live embedding profile provision: no provider dispatch at provisioning."""
from dataclasses import replace
from pathlib import Path
import argparse,os,re,sys
from uuid import UUID
from .contracts import canonical_json,content_digest,load_json
from .stand_embedding import deployment,ENDPOINT,MODEL
from .stand_live_semantic import _gate
from .stand_learning import need
from .stand_live_service import write_once
from .stand_research import StandResearch,_read_private
from .stand_knowledge_backend import DSN_ENV
from .stand_pg_compose import dsn
from .runtime_stand import RuntimeStand,_private_dir
from .provider_https_transport import _key
from .knowledge_search import SQLiteVectors
FORMAT='ares.stand.embedding-auto/1'
CONFIG='auto-policy.json'
DIMENSIONS=2560
CONTEXT=16000 # Conservative byte-bound reservation within provider-advertised 16k context.
def read_policy(s):
    p=load_json(_read_private(s.root/'embedding'/CONFIG))
    need(type(p) is dict and set(p)==set('format scope source operator_id account_id secret_version endpoint model model_revision dimensions timeout_seconds reserve_input_tokens included_plan_authorized input_price_per_million currency lease_seconds expires_at_ms chat_policy_digest group_account_id'.split()) and p['format']==FORMAT and all(p[k]==getattr(s,k) for k in ('scope','source','operator_id')) and p['endpoint']==ENDPOINT and p['model']==MODEL and p['dimensions']==DIMENSIONS and p['reserve_input_tokens']==CONTEXT,'embedding_auto_policy')
    return p
def bind_pg():
    # Mount application credential only; never admin/migration role or external DB.
    os.environ[DSN_ENV]=dsn('app')
def bootstrap(s,key,*,authorize,expires_at_epoch,timeout_seconds,lease_seconds):
    need(authorize is True and type(key) is bytes and re.fullmatch(rb'[!-~]+\n?',key) is not None and 0<len(key.rstrip(b'\n'))<=4095,'embedding_auto_approval')
    gate=_gate(s)
    with s.session.atomic() as db:chat,_,digest,_,_=gate._current(db)
    need(chat['included_plan_authorized'] is True and type(expires_at_epoch) is int and expires_at_epoch*1000<=chat['expires_at_ms'] and type(timeout_seconds) is int and type(lease_seconds) is int and 0<timeout_seconds<lease_seconds<=86400,'embedding_auto_budget')
    from .stand_learning import now
    need(now()<expires_at_epoch,'embedding_auto_deadline')
    need(_key(s.root/'live-provider-keys',chat['secret_version'],4096)!=key.rstrip(b'\n').decode('ascii'),'embedding_auto_distinct_secret')
    root=s.root/'embedding';root.mkdir(mode=0o700,exist_ok=True);_private_dir(root)
    need(not os.path.lexists(root/'live-policy.json'),'embedding_auto_legacy_conflict')
    path=root/CONFIG
    old=read_policy(s) if os.path.lexists(path) else None
    # Deterministic owner-scoped credential identity survives interrupted local provisioning.
    version=old['secret_version'] if old else str(UUID(hex=content_digest([s.operator_id,digest,'embedding-key'])[:32],version=4));account=old['account_id'] if old else str(UUID(hex=content_digest([s.operator_id,digest,'embedding-account'])[:32],version=4))
    p={'format':FORMAT,'scope':s.scope,'source':s.source,'operator_id':s.operator_id,'account_id':account,'secret_version':version,'endpoint':ENDPOINT,'model':MODEL,'model_revision':'neuraldeep-advertised-2560-v1','dimensions':DIMENSIONS,'timeout_seconds':timeout_seconds,'reserve_input_tokens':CONTEXT,'included_plan_authorized':True,'input_price_per_million':'0','currency':'USD','lease_seconds':lease_seconds,'expires_at_ms':expires_at_epoch*1000,'chat_policy_digest':digest,'group_account_id':chat['account_id']}
    need(old is None or old==p,'embedding_auto_policy_conflict')
    deployment(p) # exact K08 schema validation, no I/O
    # Verify actual authorized K01 backend and count available scoped publication metadata; no query/embedding.
    with StandResearch(s,existing_knowledge=True) as svc:through=svc.reader.snapshot()
    directory=root/'secrets';directory.mkdir(mode=0o700,exist_ok=True);_private_dir(directory)
    write_once(directory/(version+'.key'),key.rstrip(b'\n')+b'\n')
    with SQLiteVectors(root/'vectors.db'):pass
    write_once(path,canonical_json(p))
    return {'configured':True,'model':MODEL,'dimensions':DIMENSIONS,'catalog_through':through,'provider_calls_added_by_command':0,'profile_source':'provider_catalog_not_yet_response_verified'}
def main(argv=None):
    cli=argparse.ArgumentParser(allow_abbrev=False);cli.add_argument('--root',required=True,type=Path);cli.add_argument('--approve-live-embedding',action='store_true',required=True)
    for k in ('expires-at-epoch','timeout-seconds','lease-seconds'):cli.add_argument('--'+k,required=True,type=int)
    a=cli.parse_args(argv)
    try:
        key=sys.stdin.buffer.read(4097);bind_pg()
        with RuntimeStand.open(a.root) as s:result=bootstrap(s,key,authorize=a.approve_live_embedding,expires_at_epoch=a.expires_at_epoch,timeout_seconds=a.timeout_seconds,lease_seconds=a.lease_seconds)
        print(canonical_json(result).decode());return 0
    except Exception:print('embedding.auto_bootstrap_failed_closed');return 1
if __name__=='__main__':raise SystemExit(main())
