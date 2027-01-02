"""Explicit, irreversible owner opt-in to verified prepared native evaluation.

Config marker commits before SQLite binding. Exact repeat repairs only that
marker-first crash window. Recovery is an explicit one-incident owner action;
there is no cold downgrade.
"""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
from uuid import uuid4

from .contracts import canonical_json,load_json
from .runtime_stand import RuntimeStand,CONFIG,_owned_file,_read_json,_decode_config
from .runtime_stream import StreamPool
from .stand_ingress import exclusive_ingress
from . import runtime_stream_guard as guard


def _write_marker(stand,marker):
    path=stand.root/CONFIG
    doc=_read_json(path,32*1024,private=True)
    identity=_decode_config(doc)
    guard.need(identity==(stand.scope,stand.source,stand.operator_id,stand.policy,stand.runtime_sha256),
               'runtime.stream_scope_denied')
    old=doc.get('runtime_stream')
    if old is not None:
        guard.need(old==marker,'runtime.stream_mode_conflict')
        return
    tmp=stand.root/('.runtime-stream-config-'+uuid4().hex)
    try:
        fd=_owned_file(tmp,create=True)
        with os.fdopen(fd,'wb') as f:
            f.write(canonical_json({**doc,'runtime_stream':marker}))
            f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(stand.root,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    finally:
        if tmp.exists():tmp.unlink()


def enable(root,runtime,policy_path,policy_sha256,*,approve):
    guard.need(approve is True,'runtime.stream_approval_required')
    fd=_owned_file(policy_path,writable=False)
    with os.fdopen(fd,'rb') as f:raw=f.read(32*1024+1)
    guard.need(len(raw)<=32*1024 and hashlib.sha256(raw).hexdigest()==policy_sha256,
               'runtime.stream_policy_digest')
    document=guard.validate_policy(load_json(raw))
    with exclusive_ingress(root),RuntimeStand.open(root,runtime_binary=runtime,allow_unconfigured_stream=True) as stand:
        guard.need((document['scope'],document['source'],document['operator_id'],document['runtime_sha256'])==
                   (stand.scope,stand.source,stand.operator_id,stand.runtime_sha256),'runtime.stream_scope_denied')
        marker={'format':guard.MODE,'policy':document,'policy_sha256':policy_sha256,
                'stream_id':stand.flow.research_stream_id}
        if stand.stream_mode is not None:
            guard.need(stand.stream_mode==marker,'runtime.stream_mode_conflict')
        existing=guard.mode(stand.flow.db,canonical_json(stand.scope),stand.source)
        if existing is None:
            guard.configure(stand.flow,marker,apply=False)
            pin=stand.active_pin()
            guard.need(pin is not None,'runtime.stream_pin_required')
            # Actual verified native stream handshake; no RAW, no attempt.
            with StreamPool(stand.runtime.binary,stand.runtime_sha256,guard.stream_policy(document)) as probe:
                guard.need(probe.evaluate(pin,stand.bundles.artifact(pin),[])==[],'runtime.stream_preflight')
            _write_marker(stand,marker)
            guard.configure(stand.flow,marker)
        else:
            guard.need(existing[0]==marker,'runtime.stream_mode_conflict')
            guard.need(stand.stream_mode==marker,'runtime.stream_mode_mismatch')
    with RuntimeStand.open(root,runtime_binary=runtime) as stand:
        return stand.flow.stream_quarantine_status(stand.scope,stand.source)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument('--root',required=True,type=Path);p.add_argument('--runtime',type=Path)
    sub=p.add_subparsers(dest='action',required=True)
    a=sub.add_parser('enable',allow_abbrev=False)
    a.add_argument('--policy',required=True,type=Path);a.add_argument('--policy-sha256',required=True)
    a.add_argument('--approve-prepared-stream',action='store_true',required=True)
    sub.add_parser('status',allow_abbrev=False)
    a=sub.add_parser('inspect-quarantine',allow_abbrev=False)
    a.add_argument('--quarantine-digest',required=True)
    a=sub.add_parser('recover',allow_abbrev=False)
    a.add_argument('--approval',required=True,type=Path);a.add_argument('--approval-sha256',required=True)
    a.add_argument('--approve-quarantine-recovery',action='store_true',required=True)
    args=p.parse_args(argv)
    try:
        if args.action=='enable':
            result=enable(args.root,args.runtime,args.policy,args.policy_sha256,approve=args.approve_prepared_stream)
        elif args.action=='inspect-quarantine':
            from .stand_stream_recovery import inspect
            result=inspect(args.root,args.runtime,args.quarantine_digest)
        elif args.action=='recover':
            from .stand_stream_recovery import recover
            result=recover(args.root,args.runtime,args.approval,args.approval_sha256,approve=args.approve_quarantine_recovery)
        else:
            with RuntimeStand.open(args.root,runtime_binary=args.runtime) as stand:
                result=stand.flow.stream_quarantine_status(stand.scope,stand.source)
        print(canonical_json(result).decode());return 0
    except Exception as e:
        code=str(e)
        if code not in {'stand.busy','ingress.already_running','runtime.stream_approval_required',
            'runtime.stream_policy_digest','runtime.stream_policy_shape','runtime.stream_mode_conflict',
            'runtime.stream_mode_required','runtime.stream_mode_mismatch','runtime.stream_scope_denied',
            'runtime.stream_pin_required','runtime.stream_preflight','runtime.stream_mode_integrity',
            'runtime.stream_recovery_approval','runtime.stream_recovery_binding','runtime.stream_recovery_missing',
            'runtime.stream_recovery_conflict','runtime.stream_recovery_controls','runtime.stream_recovery_binary',
            'runtime.stream_recovery_pending'}:
            code='runtime.stream_failed_closed'
        print(canonical_json({'error':code}).decode());return 1


if __name__=='__main__':raise SystemExit(main())
