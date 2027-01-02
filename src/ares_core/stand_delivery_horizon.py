"""Activate private V2 delivery horizon using an exact owner policy and irreversible approval."""
import argparse
import hashlib
import os
from pathlib import Path
from .contracts import canonical_json,load_json
from .runtime_stand import RuntimeStand,HORIZON_FORMAT,_owned_file
from .stand_retention import _upgrade
from .stand_ingress import exclusive_ingress
from .runtime_delivery_horizon import HorizonPolicy,configure,need

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument('--root',required=True,type=Path);p.add_argument('--runtime',type=Path)
    p.add_argument('--policy',required=True,type=Path);p.add_argument('--policy-sha256',required=True)
    p.add_argument('--approve-v2-expiring-delivery-horizon',required=True,action='store_true')
    p.add_argument('--approve-discard-unexported-complete',required=True,action='store_true')
    a=p.parse_args(argv)
    try:
        fd=_owned_file(a.policy,writable=False)
        with os.fdopen(fd,'rb') as f:raw=f.read(32*1024+1)
        need(len(raw)<=32*1024 and hashlib.sha256(raw).hexdigest()==a.policy_sha256,'delivery.policy_digest')
        policy=HorizonPolicy.parse(load_json(raw));r=policy.retirement
        with exclusive_ingress(a.root), RuntimeStand.open(a.root,runtime_binary=a.runtime,allow_unconfigured_horizon=True) as stand:
            need((r.scope,r.source,r.operator_id)==(stand.scope,stand.source,stand.operator_id),'delivery.scope_denied')
            need(not any(os.path.lexists(stand.root/('projections.db'+suffix)) for suffix in ('','-wal','-shm','-journal')),'retirement.projection_journal_present')
            # Old v1/v2 launchers fail on the durable marker before accessing DB.
            # A crash before configuration leaves V2 preflight closed until rerun.
            configure(stand.flow,policy,apply=False)
            _upgrade(stand,HORIZON_FORMAT)
            configure(stand.flow,policy)
        print(canonical_json({'format':'ares.stand.delivery-horizon/2','configured':True}).decode());return 0
    except Exception as exc:
        code=str(exc)
        if code not in {'stand.busy','ingress.already_running','delivery.policy_digest','delivery.scope_denied','delivery.policy_conflict','delivery.policy_shape','delivery.policy_range','retirement.policy_conflict','retirement.installation_policy_conflict','retirement.projection_journal_present'}:code='delivery.failed_closed'
        print(canonical_json({'error':code}).decode());return 1
if __name__=='__main__':raise SystemExit(main())
