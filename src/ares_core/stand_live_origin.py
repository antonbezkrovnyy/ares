"""Owner CLI for one fresh local V2 collector origin; no fixture/model authority."""
import argparse
from pathlib import Path
from .contracts import canonical_json,content_digest
from .runtime_stand import RuntimeStand
from .stand_ingress import exclusive_ingress
from .stand_research import _document,_read_private
from . import runtime_live_origin as origin

def _status(stand):
    result=origin.status(stand.flow,stand.scope,stand.source)
    with stand.flow._tx():
        cfg=origin.policy_for(stand.flow.db,canonical_json(stand.scope),stand.source)
    mode=stand.reconciler.occurrence_mode(stand.source)
    return {**result,'scope':stand.scope,'source':stand.source,'operator_id':stand.operator_id,
        'runtime_stream_id':stand.flow.research_stream_id,'generation_id':cfg[0]['generation_id'] if cfg else None,
        'collector_config_sha256':cfg[0]['collector_config_sha256'] if cfg else None,
        'expires_at_epoch':cfg[0]['expires_at_epoch'] if cfg else None,
        'research_identity_mode':mode['identity_mode'] if mode else 'legacy_content_grouped'}

def approve(root,runtime,policy_path,sha,*,authorize,per_occurrence=False):
    origin.need(authorize is True,'approval_required')
    body=_document(_read_private(policy_path),sha)
    with exclusive_ingress(root),RuntimeStand.open(root,runtime_binary=runtime) as stand:
        origin.configure(stand.flow,body,file_sha=sha,scope=stand.scope,source=stand.source,
            operator_id=stand.operator_id,authorize=authorize)
        if per_occurrence:stand.reconciler.configure_live_occurrence_mode(stand.source,stand.operator_id,content_digest(body),authorize=True)
        return _status(stand)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--root',required=True,type=Path);p.add_argument('--runtime',type=Path)
    sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('approve',allow_abbrev=False);a.add_argument('--policy',required=True,type=Path);a.add_argument('--sha256',required=True);a.add_argument('--approve-local-live-origin',required=True,action='store_true');a.add_argument('--approve-per-occurrence-research',action='store_true')
    a=sub.add_parser('revoke',allow_abbrev=False);a.add_argument('--approve',required=True,action='store_true')
    sub.add_parser('status',allow_abbrev=False);args=p.parse_args(argv)
    try:
        if args.command=='approve':body=approve(args.root,args.runtime,args.policy,args.sha256,authorize=args.approve_local_live_origin,per_occurrence=args.approve_per_occurrence_research)
        else:
            with RuntimeStand.open(args.root,runtime_binary=args.runtime) as stand:
                if args.command=='revoke':origin.revoke(stand.flow,stand.scope,stand.source,operator_id=stand.operator_id,authorize=args.approve)
                body=_status(stand)
        print(canonical_json(body).decode(),flush=True);return 0
    except Exception as exc:
        # Do not expose paths, documents, raw or arbitrary exception text.
        code=str(exc)
        if not (isinstance(exc,origin.OriginError) and code.startswith('live_origin.') and code.replace('.','').replace('_','').isalnum()) and code not in {'stand.busy','ingress.already_running','feedback.occurrence_mode_fresh_required','feedback.occurrence_mode_backend','feedback.occurrence_mode_origin','feedback.occurrence_mode_inactive'}:code='live_origin.failed_closed'
        print(canonical_json({'error':code}).decode(),flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
