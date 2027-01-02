"""Independent PG retirement publisher, no model key/network/SQLite writes."""
import argparse,signal,time
from pathlib import Path
from threading import Event
from .stand_pg_occurrence_compose import ROOT,SCHEMA,dsn,verify_app
from .postgres import PostgreSQLStateStore
from .postgres_expired_retirement import approve_retirement,export_retirement
from .postgres_control_binding import local_marker
from .contracts import canonical_json
from .postgres_occurrence_queue import require

def main(argv=None):
    cli=argparse.ArgumentParser(allow_abbrev=False);cli.add_argument('--root',type=Path,default=ROOT)
    sub=cli.add_subparsers(dest='command',required=True)
    for cmd in ('approve','run','export'):
        p=sub.add_parser(cmd);p.add_argument('--approve-expired-provisional-retirement',action='store_true',required=True)
        if cmd=='run':p.add_argument('--poll-seconds',type=int,default=2)
    a=cli.parse_args(argv)
    try:
        verify_app()
        with PostgreSQLStateStore(dsn('app'),schema=SCHEMA) as store:
            if a.command=='approve':result=approve_retirement(a.root,store,authorize=a.approve_expired_provisional_retirement)
            elif a.command=='export':result=export_retirement(a.root,store,authorize=a.approve_expired_provisional_retirement)
            else:
                require(type(a.poll_seconds) is int and 1<=a.poll_seconds<=60,'retirement_poll')
                stop=Event()
                for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:stop.set())
                print(canonical_json({'event':'ready','authority':'postgresql','raw_material_access':False,'provider_authority':False}).decode(),flush=True)
                last=time.monotonic()
                while not stop.is_set():
                    if time.time()>=local_marker(a.root)['expires_at_epoch']:
                        # Expired approval isn't a crash/restart condition.
                        stop.wait(a.poll_seconds);continue
                    r=export_retirement(a.root,store,authorize=a.approve_expired_provisional_retirement)
                    if time.monotonic()-last>=30:
                        print(canonical_json({'event':'heartbeat',**r}).decode(),flush=True);last=time.monotonic()
                    stop.wait(a.poll_seconds)
                result={'stopped':True}
        print(canonical_json(result).decode(),flush=True);return 0
    except Exception:
        print('{"error":"postgres_retirement.failed_closed"}',flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
