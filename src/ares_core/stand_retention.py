"""Owner-locked, finite COMPLETE retirement, dry run by default.

No network, raw read, old-launcher downgrade, tombstone expiry, or automatic GC.
"""
from __future__ import annotations

import argparse
from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
from uuid import uuid4

from .contracts import canonical_json, load_json
from .runtime_stand import (RuntimeStand, StandError, CONFIG, FORMAT, RETIREMENT_FORMAT, HORIZON_FORMAT,
                            _owned_file, _read_json, _decode_config)
from .runtime_retention import RetirementPolicy, retire, need
from .stand_ingress import exclusive_ingress


def _policy(path, digest):
    fd = _owned_file(path, writable=False)
    with os.fdopen(fd, 'rb') as f:
        raw = f.read(32*1024+1)
    need(len(raw)<=32*1024 and hashlib.sha256(raw).hexdigest()==digest, 'retirement.policy_digest')
    return RetirementPolicy.parse(load_json(raw))


def _upgrade(stand, target=RETIREMENT_FORMAT):
    """Durable old-launcher rejection BEFORE the first retirement transaction."""
    path=stand.root/CONFIG
    document=_read_json(path,32*1024,private=True)
    scope,source,operator,policy,digest=_decode_config(document)
    need((scope,source,operator,policy,digest)==(stand.scope,stand.source,stand.operator_id,stand.policy,stand.runtime_sha256),
         'retirement.scope_denied')
    if document['format']==target:
        return
    need(document['format']==FORMAT or (target==HORIZON_FORMAT and document['format']==RETIREMENT_FORMAT),'retirement.config_format')
    tmp=stand.root/('.retirement-config-'+str(uuid4()))
    try:
        fd=_owned_file(tmp,create=True)
        with os.fdopen(fd,'wb') as f:
            f.write(canonical_json({**document,'format':target})); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(stand.root,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if tmp.exists(): tmp.unlink()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument('--root',required=True,type=Path);p.add_argument('--runtime',type=Path)
    p.add_argument('--policy',required=True,type=Path);p.add_argument('--policy-sha256',required=True)
    p.add_argument('--limit',required=True,type=int);p.add_argument('--apply',action='store_true')
    p.add_argument('--approve-discard-unexported-complete',action='store_true')
    a=p.parse_args(argv)
    try:
        need(a.apply==a.approve_discard_unexported_complete,'retirement.explicit_disposition_required')
        policy=_policy(a.policy,a.policy_sha256)
        with (exclusive_ingress(a.root) if a.apply else nullcontext()), RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
            need((policy.scope,policy.source,policy.operator_id)==(stand.scope,stand.source,stand.operator_id),'retirement.scope_denied')
            # Projection manifests live in a separate journal and may still need
            # exact source bytes. Until cross-journal reference tracking exists,
            # fail closed for any stand where this feature was used.
            need(not any(os.path.lexists(stand.root/('projections.db'+suffix)) for suffix in ('','-wal','-shm','-journal')),
                 'retirement.projection_journal_present')
            need(stand.format!=HORIZON_FORMAT,'delivery.v2_maintenance_only')
            result=retire(stand.flow,policy,limit=a.limit,apply=False)
            if a.apply:
                _upgrade(stand)
                result=retire(stand.flow,policy,limit=a.limit,apply=True)
        print(canonical_json(result).decode());return 0
    except (ValueError,TypeError,OSError) as exc:
        # Never reflect malformed documents, OS paths, or private record contents.
        code=str(exc)
        if code not in {'stand.busy','ingress.already_running','retirement.explicit_disposition_required','retirement.policy_digest','retirement.scope_denied',
                        'retirement.batch','retirement.policy_conflict','retirement.installation_policy_conflict','retirement.output_ref_integrity',
                        'retirement.capacity','retirement.policy_shape','retirement.output_disposition','retirement.projection_journal_present'}:
            code='retirement.failed_closed'
        print(canonical_json({'error':code}).decode());return 1
    except Exception:
        print('{"error":"retirement.failed_closed"}');return 1


if __name__=='__main__':
    raise SystemExit(main())
