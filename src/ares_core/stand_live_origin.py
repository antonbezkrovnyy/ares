"""Owner CLI for one fresh local V2 collector origin; no fixture/model authority."""
import argparse
from pathlib import Path
from .contracts import canonical_json
from .runtime_stand import RuntimeStand
from .stand_ingress import exclusive_ingress
from .stand_research import _document,_read_private
from . import runtime_live_origin as origin

def approve(root,runtime,policy_path,sha,*,authorize):
    origin.need(authorize is True,'approval_required')
    body=_document(_read_private(policy_path),sha)
    with exclusive_ingress(root),RuntimeStand.open(root,runtime_binary=runtime) as stand:
        origin.configure(stand.flow,body,file_sha=sha,scope=stand.scope,source=stand.source,
            operator_id=stand.operator_id,authorize=authorize)
        return origin.status(stand.flow,stand.scope,stand.source)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--root',required=True,type=Path);p.add_argument('--runtime',type=Path)
    sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('approve',allow_abbrev=False);a.add_argument('--policy',required=True,type=Path);a.add_argument('--sha256',required=True);a.add_argument('--approve-local-live-origin',required=True,action='store_true')
    a=sub.add_parser('revoke',allow_abbrev=False);a.add_argument('--approve',required=True,action='store_true')
    sub.add_parser('status',allow_abbrev=False);args=p.parse_args(argv)
    try:
        if args.command=='approve':body=approve(args.root,args.runtime,args.policy,args.sha256,authorize=args.approve_local_live_origin)
        else:
            with RuntimeStand.open(args.root,runtime_binary=args.runtime) as stand:
                if args.command=='revoke':origin.revoke(stand.flow,stand.scope,stand.source,operator_id=stand.operator_id,authorize=args.approve)
                body=origin.status(stand.flow,stand.scope,stand.source)
        print(canonical_json(body).decode(),flush=True);return 0
    except Exception as exc:
        # Do not expose paths, documents, raw or arbitrary exception text.
        code=str(exc)
        if not (isinstance(exc,origin.OriginError) and code.startswith('live_origin.') and code.replace('.','').replace('_','').isalnum()) and code not in {'stand.busy','ingress.already_running'}:code='live_origin.failed_closed'
        print(canonical_json({'error':code}).decode(),flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
