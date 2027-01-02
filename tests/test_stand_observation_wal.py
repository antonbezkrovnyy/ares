"""Actual local SQLite WAL and HTTP observer, without Rust or Docker.

The flow evaluator below is an explicit deterministic test double. Native
ingress and real read-only Docker mount are separate CI acceptance tests.
"""
from pathlib import Path
import os,sqlite3,sys,time,json
from tempfile import TemporaryDirectory
from threading import Thread
from unittest import TestCase
from uuid import uuid4
from ares_core.domains import SOURCE
from ares_core.runtime_stand import RuntimeStand
from ares_core.runtime_flow import RuntimeFlow
from ares_core.state import SQLiteStateStore
from ares_core.stand_observability import _readonly
from ares_core.stand_observation_anchor import anchor,check
from test_stand_dashboard import server,request
def uid():return str(uuid4())

class DashboardWALTests(TestCase):
    def test_existing_readonly_sidecars_snapshot_committed_wal(self):
        with TemporaryDirectory() as td:
            root=Path(td);p=root/"runtime.db";w=sqlite3.connect(p,isolation_level=None)
            try:
                w.execute("PRAGMA journal_mode=WAL");w.execute("CREATE TABLE counter(n INTEGER)")
                w.execute("INSERT INTO counter VALUES(1)")
                files=[p,Path(str(p)+"-wal"),Path(str(p)+"-shm")]
                for f in files:f.chmod(0o400)
                root.chmod(0o500)
                try:
                    with _readonly(root,"runtime.db") as r:
                        self.assertEqual(r.execute("SELECT count(*) FROM counter").fetchone()[0],1)
                        # Previously opened writer can still commit under the
                        # reader's pinned transaction; reader sees own snapshot.
                        w.execute("INSERT INTO counter VALUES(2)")
                        self.assertEqual(r.execute("SELECT count(*) FROM counter").fetchone()[0],1)
                    with _readonly(root,"runtime.db") as r:
                        self.assertEqual(r.execute("SELECT count(*) FROM counter").fetchone()[0],2)
                finally:
                    root.chmod(0o700)
                    for f in files:f.chmod(0o600)
            finally:w.close()

    def test_authenticated_http_concurrent_f07_and_detached_state_10eps(self):
        with TemporaryDirectory() as td:
            root=Path(td)/"stand";binary=Path(sys.executable)
            # Initialization checks binary identity but never invokes it.
            with RuntimeStand.create(root,SOURCE,demo_profile=True,runtime_binary=binary) as s:
                scope=s.scope;operator=s.operator_id;policy=s.policy
            def pin(sc,src):
                return {"scope":sc,"source_id":src,"bundle_id":"a"*64,"artifact_digest":"b"*64,"runtime_version":"1.0.0"}
            def evaluate(*_):
                return {"outcome":"unknown_format","diagnostics":["parser.no_match"],"matched_parsers":[],"event":None}
            marker="PRIVATE_SYNTHETIC_WAL_FIXTURE"
            with anchor(root),server(root,binary) as (_,port,token):
                check(root);errors=[]
                def produce():
                    try:
                        with RuntimeFlow.open_existing(root/"runtime.db",root/"events",pin,evaluate,policy=policy,busy_timeout_seconds=3) as flow,SQLiteStateStore(root/"state.db",existing=True) as db:
                            session=db.session(scope,operator);due=time.monotonic()
                            for i in range(20):
                                r=flow.ingest_bytes(scope,SOURCE,uid(),0,(marker+str(i)).encode())
                                assert r["outcome"]=="unknown_format"
                                session.create_task(uid(),owner_domain="parser",kind="research_parser",operation_id=uid())
                                due+=.1;time.sleep(max(0,due-time.monotonic()))
                    except BaseException as e:errors.append(type(e).__name__)
                t=Thread(target=produce);t.start();last=0;reads=0
                try:
                    deadline=time.monotonic()+15
                    while t.is_alive() and time.monotonic()<deadline:
                        code,_,body=request(port,token=token);self.assertEqual(code,200)
                        self.assertNotIn(marker.encode(),body)
                        r=json.loads(body)["snapshot"];count=r["runtime"]["accepted_observations"]
                        self.assertGreaterEqual(count,last);last=count;reads+=1
                        self.assertEqual(r["consistency"],"per_database_read_transaction_not_cross_database_atomic")
                        time.sleep(.05)
                finally:t.join(20)
                self.assertFalse(t.is_alive());self.assertEqual(errors,[]);self.assertGreater(reads,0)
                code,_,body=request(port,token=token);self.assertEqual(code,200)
                s=json.loads(body)["snapshot"]
                self.assertEqual(s["runtime"]["accepted_observations"],20)
                self.assertEqual(s["runtime"]["latest_outcomes"]["unknown_format"],20)
                self.assertEqual(s["control"]["task_states"]["REQUESTED"],20)
                self.assertNotIn(marker.encode(),body);check(root)
