"""Actual isolated PostgreSQL observer roles + real Rust P3–P7 + HTTP readback."""
import json,os,unittest
from pathlib import Path
from unittest import mock
from uuid import uuid4

from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_knowledge_backend import configure_postgres,DSN_ENV
from ares_core.stand_research import StandResearch
from ares_core.knowledge_registry import migrate_knowledge_postgres
from ares_core.knowledge_pilot import _parser_controls,_parser_suite,_publish_parser
from ares_core.domains import baseline_rules
from ares_core.contracts import canonical_json,content_digest
from ares_core.stand_pg_results_publisher import (HOSTS,bindings,setup_role,verify_role,publish_once,read_snapshot,
    SNAPSHOT,snapshot_body,write_snapshot,control_projection)
import test_postgres_occurrence_control as fixture
import test_postgres_occurrence_publication as publication
from test_stand_dashboard import server,request
DSN=os.environ.get("ARES_TEST_POSTGRES_DSN")

@unittest.skipUnless(DSN and runtime_binary(),"actual isolated PostgreSQL + Rust required")
class PGWebResults(unittest.TestCase):
    _actual_review=getattr(publication.PublicationPostgres,"_actual_review",None)
    def database(self,prefix,which):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import conninfo_to_dict,make_conninfo
        import secrets
        stem="obs_"+uuid4().hex[:12];db=stem+"_"+which;roles={x:stem+"_"+x for x in ("admin","migrate","observer")}
        passwords={x:secrets.token_hex(32) for x in roles}
        with psycopg.connect(DSN,autocommit=True) as c:
            c.execute(sql.SQL("CREATE ROLE {} LOGIN CREATEROLE PASSWORD {}").format(sql.Identifier(roles["admin"]),sql.Literal(passwords["admin"])))
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT PASSWORD {}").format(sql.Identifier(roles["migrate"]),sql.Literal(passwords["migrate"])))
            c.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(sql.Identifier(db),sql.Identifier(roles["admin"])))
        def conn(role):
            args=conninfo_to_dict(DSN);args.update(dbname=db,user=roles[role],password=passwords[role]);return make_conninfo(**args)
        with psycopg.connect(conn("admin")) as c:
            c.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(db)))
            c.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
            c.execute(sql.SQL("GRANT CONNECT,CREATE ON DATABASE {} TO {}").format(sql.Identifier(db),sql.Identifier(roles["migrate"])))
        def clean():
            with psycopg.connect(DSN,autocommit=True) as c:
                c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(db)))
                # admin holds ADMIN OPTION on the observer it created; drop observer first.
                for role in ("observer","migrate","admin"):c.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(roles[role])))
        self.addCleanup(clean)
        return db,stem,conn,passwords["observer"]

    def test_exact_role_and_live_pg_native_results_http_staleness(self):
        self._web_results(incomplete=False)

    def test_unverified_taxonomy_upstream_gap_visible_without_semantic_claim(self):
        self._web_results(incomplete=True)

    def _web_results(self,incomplete):
        import psycopg
        from psycopg import sql
        cdb,cuser,control,csecret=self.database("control","control");kdb,kuser,knowledge,ksecret=self.database("knowledge","knowledge")
        kschema="ares_knowledge"
        migrate_knowledge_postgres(knowledge("migrate"),schema=kschema)
        captured={};original=fixture.P2Postgres.setUp
        def prep(f):
            original(f);captured["fixture"]=f
            with mock.patch.dict(os.environ,{DSN_ENV:knowledge("migrate")}):
                with RuntimeStand.open(f.root) as stand:
                    configure_postgres(stand,kschema)
                    with StandResearch(stand) as svc:
                        writer,pub=svc._actor("parser","researcher"),svc._actor("parser","publisher")
                        class Gate: trusted=[]
                        native=baseline_rules().to_dict()["parsers"][0]
                        proof=_parser_controls(writer,Gate(),native["id"],_parser_suite(kv=True))
                        svc._trust(proof,"owner_controls");captured["pin"]=_publish_parser(writer,pub,native,proof)
        # Actual P3 fixture: genuine F07 native ingress, bounded fake-provider
        # F03/F04 calls, provisional publication and Rust overlay re-use.
        with mock.patch.object(fixture,"DSN",control("migrate")),mock.patch.object(publication,"DSN",control("migrate")),mock.patch.object(fixture.P2Postgres,"setUp",prep):
            if incomplete:publication.PublicationPostgres.test_actual_unapproved_taxonomy_proposal_without_complete_upstream(self)
            else:publication.PublicationPostgres.test_actual_neutral_catalog_observed_action_enum_native_taxonomy(self)
        f=captured["fixture"];root=f.root
        # Match the actual isolated base schemas/database roles; production
        # constants are fixed by the Compose deployment.
        mapping={"control":("127.0.0.1",cdb,cuser,f.schema,"ares_observer_control","/unused"),
                 "knowledge":("127.0.0.1",kdb,kuser,kschema,"ares_observer_k01","/unused")}
        with mock.patch.dict(HOSTS,mapping),mock.patch("ares_core.stand_pg_results_publisher._secret",side_effect=lambda which,role:{"control":csecret,"knowledge":ksecret}[which]):
            identity,marker,k=bindings(root)
            for which,make in (("control",control),("knowledge",knowledge)):
                setup_role(make("admin"),make("migrate"),make("observer"),which,identity,marker)
                verify_role(make("observer"),which)
            # Observer can read only granted metadata views, never the rule or
            # compiled P7 cache artifacts in authoritative application tables.
            with psycopg.connect(control("observer"),autocommit=True) as c:
                for name,column in (("p3_candidate","rule"),("p5_norm_draft_execution","rule"),
                                    ("p6_tax_draft_execution","rule"),("p7_chain_cache","body")):
                    with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                        c.execute(sql.SQL("SELECT {} FROM {}.{}").format(sql.Identifier(column),sql.Identifier(f.schema),sql.Identifier(name)))
            with psycopg.connect(knowledge("observer")) as c:
                with self.assertRaises(psycopg.Error):
                    c.execute(sql.SQL("SELECT content FROM {}.k01_candidates").format(sql.Identifier(kschema)))
            self.assertTrue(publish_once(root,control("observer"),knowledge("observer")))
            r=read_snapshot(root,identity)
            self.assertEqual(r["backend"],"postgres_control",r)
            self.assertEqual(r["knowledge"]["groups"]["parser"]["rows"][0]["digest"],captured["pin"]["digest"])
            self.assertTrue(r["overlay"]["available"],r["overlay"])
            self.assertTrue(r["overlay"]["includes_provisional"])
            self.assertTrue(r["queue"]["candidate_states"]["staged"])
            self.assertTrue(r["calls"]["rows"])
            self.assertTrue(r["review"]["available"])
            if r["semantic"]["available"]:
                n=r["semantic"]["groups"]["normalization"]["rows"]
                self.assertTrue(n)
                drafted=[x for x in n if x["state"]=="drafted"]
                self.assertTrue(drafted,n)
                self.assertTrue(drafted[0]["native_parity"])
                self.assertFalse(drafted[0]["semantic_ground_truth_verified"])
                self.assertIsNone(drafted[0]["release"])
                tax=r["semantic"]["groups"]["taxonomy"]
                self.assertTrue(tax["available"],tax)
                td=[x for x in tax["rows"] if x["state"]==("proposed_unverified" if incomplete else "drafted")]
                self.assertTrue(td,tax)
                self.assertEqual(td[0]["native_parity"],not incomplete)
                self.assertEqual(td[0]["native_preview_executed"],not incomplete)
                self.assertFalse(td[0]["class_module_semantics_approved"])
                self.assertIsNone(td[0]["release"])
            if r["review"]["reviewed"] is not None:self.assertGreaterEqual(r["review"]["reviewed"],1)
            if r["queue"]["rechecks"]["available"]:self.assertIn("reused_lexical",r["queue"]["rechecks"]["states"])
            if r["trace_events"]["available"]:self.assertTrue(r["trace_events"]["rows"])
            self.assertNotIn("isolated-private-sample",json.dumps(r))
            self.assertNotIn("pg-fixture-key",json.dumps(r))
            with server(root,runtime_binary()) as (_,port,token):
                self.assertEqual(request(port,"/api/results")[0],403)
                self.assertEqual(request(port,"/api/snapshot")[0],403)
                st,_,raw=request(port,"/api/results",token)
                self.assertEqual(st,200,raw)
                actual=json.loads(raw)["results"];self.assertTrue(actual["overlay"]["available"])
                results_wire=raw
                st,_,raw=request(port,"/api/snapshot",token)
                self.assertEqual(st,200,raw)
                runtime=json.loads(raw)["snapshot"]
                self.assertFalse(runtime["control"]["available"])
                self.assertNotIn("task_states",runtime["control"])
                self.assertGreater(runtime["runtime"]["accepted_observations"],0)
                parser_preview=runtime["dashboard_details"]["parser_preview"]
                self.assertTrue(parser_preview["configured"],parser_preview)
                self.assertTrue(parser_preview["provisional"])
                self.assertGreater(sum(parser_preview["hot_attempts_by_state"].values()),0)
                # The actual P7 native runtime has evaluated fresh observations,
                # but no provisional classification is an official complete.
                chain=runtime["dashboard_details"]["pg_chain_preview"]
                self.assertEqual(set(chain),{"configured","provisional","normalization_authority", "taxonomy_authority",
                    "semantic_ground_truth_verified","cache_digest","generation","parser_overlay_id","chain_count","hot_attempts_by_state"})
                self.assertTrue(chain["configured"],chain)
                self.assertTrue(chain["provisional"])
                self.assertFalse(chain["normalization_authority"])
                self.assertFalse(chain["taxonomy_authority"])
                self.assertFalse(chain["semantic_ground_truth_verified"])
                self.assertEqual(chain["parser_overlay_id"],parser_preview["overlay_id"])
                self.assertEqual(chain["chain_count"],1)
                self.assertEqual(chain["generation"],1 if incomplete else 2)
                self.assertEqual(chain["hot_attempts_by_state"], {"provisional_normalized":3} if incomplete else
                    {"provisional_normalized":1,"provisional_classified":3,"provisional_taxonomy_error":1})
                self.assertEqual(runtime["runtime"]["latest_outcomes"]["complete"],0)
                self.assertGreaterEqual(runtime["runtime"]["latest_outcomes"]["unknown_format"],sum(chain["hot_attempts_by_state"].values()))
                for browser_wire in (results_wire,raw):
                    for private in (b"isolated-private-sample",b"independent-later-value",b"pg-fixture-key",b"fixture-original-actor",
                        b"fixture-original-target",b"fixture-later-actor",b"fixture-later-target",b"p7-later-private-sensor",
                        b"p7-later-private-target",b"p7-final-private-sensor",b"p7-final-private-target",b"UNOBSERVED"):
                        self.assertNotIn(private,browser_wire)
                snap=json.loads((root/SNAPSHOT).read_bytes())
                # A valid but expired snapshot cannot appear as zero or stale data.
                old=snapshot_body(identity,marker,k,snap["observed_at_epoch"]-100,snap["results"])
                write_snapshot(root,old)
                st,_,raw=request(port,"/api/results",token)
                self.assertEqual(st,503,raw);self.assertEqual(json.loads(raw)["reason"],"pg_results_stale")
                self.assertTrue(publish_once(root,control("observer"),knowledge("observer")))
                self.assertEqual(request(port,"/api/results",token)[0],200)
                forged=json.loads((root/SNAPSHOT).read_bytes())
                forged["results"]["raw"]="PRIVATE_MUST_NOT_LEAK"
                forged["digest"]=content_digest({k:v for k,v in forged.items() if k!="digest"})
                write_snapshot(root,forged)
                st,_,raw=request(port,"/api/results",token)
                self.assertEqual(st,503);self.assertNotIn(b"PRIVATE_MUST_NOT_LEAK",raw)
                self.assertTrue(publish_once(root,control("observer"),knowledge("observer")))
