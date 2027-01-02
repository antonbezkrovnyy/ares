"""Owner projections query actual independent PostgreSQL authorities, not SQLite."""
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
from unittest import TestCase,mock,skipUnless
import os,json

from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.domains import baseline_rules,SOURCE
from ares_core.stand_knowledge_backend import configure_postgres,DSN_ENV
from ares_core.stand_research import StandResearch
from ares_core.knowledge_registry import migrate_knowledge_postgres
from ares_core.knowledge_pilot import _parser_controls,_parser_suite,_publish_parser
from ares_core.stand_pg_results import control_results,k01_results
import test_postgres_occurrence_control as fixture
from test_stand_dashboard import server,request
DSN=os.environ.get("ARES_TEST_POSTGRES_DSN")

@skipUnless(DSN and runtime_binary(),"actual isolated PostgreSQL + Rust required")
class PGControlReadback(TestCase):
    setUp=fixture.P2Postgres.setUp
    send=fixture.P2Postgres.send
    local_business_counts=fixture.P2Postgres.local_business_counts

    def test_actual_control_queue_task_accounting_without_sqlite_fallback(self):
        fixture.P2Postgres.test_native_ingress_pg_bridge_and_actual_gateway_known_effect(self)
        before=self.local_business_counts()
        r=control_results(self.root,DSN)
        self.assertEqual(r["backend"],"postgres_control")
        self.assertEqual(r["queue"]["counts"],{"claimed":1,"queued":1})
        self.assertEqual(len(r["tasks"]["rows"]),1)
        self.assertEqual(r["calls"]["rows"][0]["state"],"settled")
        self.assertEqual(r["calls"]["rows"][0]["settled_input_tokens"],3)
        self.assertTrue(r["feedback"]["rows"])
        self.assertNotIn("unknown synthetic p2 distinguished sample",json.dumps(r))
        self.assertEqual(before,self.local_business_counts())

@skipUnless(DSN and runtime_binary(),"actual isolated PostgreSQL + Rust required")
class PGK01Readback(TestCase):
    def test_actual_published_k01_heads_and_legacy_fence(self):
        import psycopg
        from psycopg import sql
        schema="owner_results_"+uuid4().hex
        migrate_knowledge_postgres(DSN,schema=schema)
        def clean():
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
        self.addCleanup(clean)
        with TemporaryDirectory() as td:
            root=Path(td)/"stand"
            with mock.patch.dict(os.environ,{DSN_ENV:DSN}):
                with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                    configure_postgres(stand,schema)
                    with StandResearch(stand) as svc:
                        w,p=svc._actor("parser","researcher"),svc._actor("parser","publisher")
                        class Gate: trusted=[]
                        native=baseline_rules().to_dict()["parsers"][0]
                        proof=_parser_controls(w,Gate(),native["id"],_parser_suite(kv=True))
                        svc._trust(proof,"owner_controls");pin=_publish_parser(w,p,native,proof)
                r=k01_results(root,DSN)
                self.assertEqual(r["backend"],"postgres")
                self.assertEqual(r["groups"]["parser"]["rows"][0]["digest"],pin["digest"])
                self.assertFalse((root/"research"/"knowledge.db").exists())
                with server(root,runtime_binary()) as (_,port,token):
                    s,_,body=request(port,"/api/results",token)
                    self.assertEqual(s,200)
                    k=json.loads(body)["results"]["knowledge"]
                    self.assertFalse(k["available"])
                    self.assertEqual(k["reason"],"postgres_k01_results_required")
