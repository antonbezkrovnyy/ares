"""Keep legitimate SQLite WAL-index sidecars available for a read-only dashboard.

This dedicated local one-shot/lifetime helper holds no read transaction, creates
no application data/tables, has no provider/network interface, and relies on
the same private root as the operator. SQLite owns its auxiliary files.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import signal
import sqlite3
import threading
from .runtime_stand import _private_dir
from .sqlite_file_identity import private_sqlite_stat

WAL_DB_NAMES=("runtime.db","state.db")
class AnchorError(ValueError):pass

def _need(ok):
    if not ok:raise AnchorError("observe.wal_anchor_unavailable")

def _sidecars(p):
    for suffix in ("-wal","-shm"):
        private_sqlite_stat(Path(str(p)+suffix))

@contextmanager
def anchor(root):
    root=_private_dir(Path(root))
    with ExitStack() as stack:
        for name in WAL_DB_NAMES:
            p=root/name;private_sqlite_stat(p,writable=True)
            # mode=rw is needed only to initialize and retain SQLite-managed
            # WAL/index files. query_only prevents application writes.
            db=sqlite3.connect(p.absolute().as_uri()+"?mode=rw",uri=True,timeout=3,isolation_level=None)
            stack.callback(db.close)
            db.execute("PRAGMA query_only=ON")
            _need(db.execute("PRAGMA journal_mode").fetchone()[0]=="wal")
            db.execute("SELECT count(*) FROM sqlite_master").fetchone()
            _need(not db.in_transaction);_sidecars(p)
        yield

def check(root):
    from .stand_observability import _readonly
    root=_private_dir(Path(root))
    for name in WAL_DB_NAMES:
        _sidecars(root/name)
        with _readonly(root,name) as db:
            _need(db.execute("PRAGMA journal_mode").fetchone()[0]=="wal")

def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument("--root",type=Path,required=True);p.add_argument("--check",action="store_true");a=p.parse_args(argv)
    try:
        if a.check:check(a.root);return 0
        stop=threading.Event()
        for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:stop.set())
        with anchor(a.root):stop.wait()
        return 0
    except Exception:print("observe.wal_anchor_unavailable");return 1
if __name__=="__main__":raise SystemExit(main())
