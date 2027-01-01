"""K01 port contract. The same scenarios exercise both real database engines."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import copy
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from uuid import uuid4

from ares_core.domains import baseline_rules, demo_scope
from ares_core.knowledge_registry import (KnowledgeError, KnowledgeRegistry, PostgreSQLKnowledgeRegistry,
                                          migrate_knowledge_postgres, to_version_ref)

DSN = os.environ.get("ARES_TEST_POSTGRES_DSN")


def verdict(passed=True):
    # Test seam for the storage boundary; not a semantic domain validator.
    return dict(passed=passed, validator="test-owner/1", policy="local/1",
                checks=dict(positive=True, negative=True, boundary=True, regression=passed))


class Contract:
    pg = False

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"k01.db"
        self.schema = "test_k01_" + uuid4().hex
        self.scope = demo_scope()
        self.other = {**self.scope, "tenant_id": str(uuid4())}
        self.gate = lambda _: verdict()
        self.policy = lambda *_: True
        if self.pg:
            import psycopg
            from psycopg import sql
            def cleanup():
                with psycopg.connect(DSN, autocommit=True) as c:
                    c.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(self.schema)))
            self.addCleanup(cleanup)
            migrate_knowledge_postgres(DSN, schema=self.schema)
        self.store = self.open()
        self.p = self.session()
        self.n = self.session(domain="normalization")
        self.t = self.session(domain="taxonomy")
        self.reader = self.session(role="reader", domain=None)

    def open(self, gate=True):
        args = dict(gate=(lambda ctx: self.gate(ctx)) if gate else None, policy=lambda *args: self.policy(*args))
        reg = (PostgreSQLKnowledgeRegistry(DSN,schema=self.schema,**args) if self.pg
               else KnowledgeRegistry(self.path,**args))
        self.addCleanup(reg.close)
        return reg

    def session(self, *, domain="parser", role="owner", other=False, store=None, actor="test.svc"):
        return (store or self.store).session(self.other if other else self.scope, actor, domain=domain, roles=(role,))

    def check_error(self, code, fn, *args, **kw):
        with self.assertRaises(KnowledgeError) as c:
            fn(*args, **kw)
        self.assertEqual((code,code), (c.exception.code,str(c.exception)))

    def asset(self, *, session=None, id="kv", version="1.0.0", content=None, op=None, deps=(), evidence=()):
        return (session or self.p).stage(kind="component",id=id,version=version,title="Key value",
            description="Bounded extractor",tags=["kv","structure"],content=content or {"op":"split"},
            dependencies=deps,evidence=evidence,operation_id=op or "stage."+id+"."+version)

    def rule(self, s, doc, *, deps=(), controls=True):
        refs = []
        if controls:
            eid="controls."+doc["id"]+"."+doc["version"]
            refs.append(s.record_evidence(eid,kind="controls",content={"suite":["positive","negative","boundary"]},
                                          operation_id="freeze."+eid))
        return s.stage(kind="rule",id=doc["id"],version=doc["version"],title="Synthetic rule",
                       description="Synthetic F05 rule",tags=[],content=doc,dependencies=deps,evidence=refs,
                       operation_id="stage."+doc["id"]+"."+doc["version"])

    def test_immutable_observation_dedup_role_tenant_size_and_scope(self):
        s=self.session(role="researcher")
        raw={"raw":"local-sensitive-marker","label":[1]}
        e=s.record_evidence("obs",kind="observation",content=raw,operation_id="observe")
        raw["label"].append(2)
        original=s.read_evidence(e)["content"]
        self.assertEqual([1],original["label"])
        self.assertEqual(e,s.operation("observe"))
        self.assertEqual(e,s.record_evidence("obs",kind="observation",content=original,operation_id="observe"))
        self.check_error("knowledge.operation_conflict",s.record_evidence,"obs",kind="observation",
                         content=raw,operation_id="observe")
        self.check_error("knowledge.immutable",s.record_evidence,"obs",kind="observation",content=raw,operation_id="other")
        self.assertEqual(1,len(s.history(kind="observation",id="obs")))
        self.assertNotIn("sensitive-marker",json.dumps(s.history()))
        for denied in (self.reader,self.session(domain="taxonomy",role="researcher"),self.session(other=True)):
            self.check_error("knowledge.denied",denied.read_evidence,e)
        self.check_error("knowledge.denied",s.record_evidence,"x",kind="research",
                         content={"upstream":{"scope":self.other}},operation_id="outside")
        self.check_error("knowledge.limit",s.record_evidence,"y",kind="research",
                         content={"v":"z"*300_000},operation_id="oversize")

    def test_no_staged_content_in_search_or_release_bridge(self):
        e=self.p.record_evidence("research",kind="research",content={"raw":"private-sample"},operation_id="record")
        k=self.asset(content={"protected":"material-only"},evidence=[e])
        candidate,release=to_version_ref(k),to_version_ref(k,published=True)
        self.assertEqual(k,self.p.resolve_version(candidate))
        self.check_error("knowledge.not_found",self.p.resolve_version,release)
        self.check_error("knowledge.not_found",self.p.read,k)
        self.check_error("knowledge.denied",self.reader.read_candidate,k)
        self.check_error("knowledge.denied",self.session(domain="taxonomy",role="researcher").read_candidate,k)
        self.assertEqual([],self.reader.list_published())
        self.check_error("knowledge.denied",self.session(role="researcher").publish,k,operation_id="deny")
        self.check_error("knowledge.no_gate",self.session(store=self.open(False)).publish,k,operation_id="no-gate")
        self.assertEqual(k,self.p.publish(k,operation_id="pub"))
        self.assertEqual(k,self.reader.resolve_version(release))
        self.assertEqual(k,self.session(store=self.open()).operation("pub"))
        self.check_error("knowledge.denied",self.session(actor="other").operation,"pub")
        item,=self.reader.list_published()
        self.assertEqual({"ref","ordinal","title","description","tags","dependencies"},set(item))
        for secret in ("private-sample","material-only",e["digest"]):
            self.assertNotIn(secret,json.dumps(item))
        self.check_error("knowledge.denied",self.reader.read,k)
        self.assertEqual([e],self.p.read(k)["evidence"])
        self.assertEqual(k,self.p.release_receipt(k)["inputs"]["candidate"])
        self.check_error("knowledge.denied",self.reader.release_receipt,k)
        for forged in ({**k,"digest":"0"*64},{**k,"id":"wrong"}):
            self.check_error("knowledge.not_found",self.reader.get_metadata,forged)

    def test_tenant_bound_keys_policy_filters_and_rechecks_receipts(self):
        k=self.asset()
        other=self.session(other=True)
        x=self.asset(session=other)
        self.p.publish(k,operation_id="pub")
        self.assertIsNone(other.head("component","kv"))
        self.check_error("knowledge.denied",other.get_metadata,k)
        self.check_error("knowledge.denied",self.asset,id="outside",deps=[x])
        other.publish(x,operation_id="pub")
        self.assertEqual((1,1),(other.snapshot(),self.reader.snapshot()))
        self.assertNotEqual(k["digest"],x["digest"])
        allowed=self.asset(id="visible"); self.p.publish(allowed,operation_id="visible")
        dependent=self.asset(id="links",deps=[k]); self.p.publish(dependent,operation_id="links")
        self.policy=lambda p,a,r: not r or r.get("id")!="kv"
        for ref in (k,dependent):
            self.check_error("knowledge.denied",self.reader.get_metadata,ref)
        self.check_error("knowledge.denied",self.p.operation,"pub")
        self.check_error("knowledge.denied",self.p.publish,k,operation_id="pub")
        self.assertEqual([allowed],[v["ref"] for v in self.reader.list_published(limit=1)])
        self.assertEqual([],self.reader.list_published(after=2,limit=1))
        self.assertEqual([],self.p.history(id="kv"))
        self.policy=lambda *_: 1
        self.check_error("knowledge.denied",self.reader.snapshot)

    def test_frozen_snapshot_versions_history_exact_find(self):
        a=self.asset(); self.p.publish(a,operation_id="a")
        snap=self.reader.snapshot()
        loop = self.asset(version="1.1.0", deps=[a], op="stage.loop")
        self.check_error("knowledge.dependency_cycle", self.p.publish, loop, expected_head=a, operation_id="loop")
        b=self.asset(version="1.1.0"); self.p.publish(b,expected_head=a,operation_id="b")
        self.assertEqual([a],[x["ref"] for x in self.reader.list_published(through=snap)])
        self.assertEqual([b],[x["ref"] for x in self.reader.list_published(after=snap,limit=1)])
        self.assertEqual(a,self.p.find("component","kv",version="1.0.0")["ref"])
        self.assertEqual(b,self.p.head("component","kv"))
        self.assertEqual(a,self.p.publish(a,operation_id="a"))
        self.assertEqual(b,self.p.head("component","kv"))
        self.check_error("knowledge.version_conflict",self.p.publish,a,expected_head=b,operation_id="rewrite")
        self.check_error("knowledge.operation_conflict",self.p.publish,b,expected_head=a,operation_id="a")
        for opts in (dict(limit=True),dict(limit=129),dict(after=-1)):
            self.check_error("knowledge.invalid",self.reader.list_published,**opts)

    def test_native_pins_reverse_transitive_impact_peer_controls_and_stale_dependency(self):
        data=baseline_rules().to_dict()
        p,n,t=[copy.deepcopy(data[k][0]) for k in ("parsers","normalizers","taxonomies")]
        c={}
        self.gate=lambda ctx:c.update(ctx) or verdict()
        P=self.rule(self.p,p)
        self.check_error("knowledge.not_found",self.rule,self.n,n,deps=[P])
        self.p.publish(P,operation_id="p")
        self.check_error("knowledge.native_dependency",self.rule,self.n,n)
        self.check_error("knowledge.native_dependency",self.rule,self.n,{**n,"parser":{**n["parser"],"digest":"0"*64}},deps=[P])
        N=self.rule(self.n,n,deps=[P]); self.n.publish(N,operation_id="n")
        T=self.rule(self.t,t,deps=[N]); self.t.publish(T,operation_id="t")
        self.assertEqual({P["digest"],N["digest"]},{r["ref"]["digest"] for r in c["dependency_closure"]})
        peer=self.rule(self.p,{**p,"id":"peer.parser"}); self.p.publish(peer,operation_id="peer")
        new=self.rule(self.p,{**p,"version":"1.1.0"}); self.p.publish(new,expected_head=P,operation_id="p2")
        self.assertEqual({N["digest"],T["digest"]},{r["ref"]["digest"] for r in c["impacted"]})
        self.assertEqual([peer],[r["ref"] for r in c["peers"]])
        self.assertEqual(P,c["previous"]["ref"])
        self.assertTrue(c["previous_evidence"])
        self.assertEqual(3,len(self.p.release_receipt(new)["inputs"]["related_evidence"]))
        n2=self.rule(self.n,{**n,"version":"1.1.0"},deps=[P])
        self.check_error("knowledge.dependency_stale",self.n.publish,n2,expected_head=N,operation_id="n2")
        self.assertEqual(P,self.n.read(N)["dependencies"][0])

    def test_parser_head_advancing_during_taxonomy_gate_invalidates_transitive_pin(self):
        data = baseline_rules().to_dict()
        p, n, t = [copy.deepcopy(data[k][0]) for k in ("parsers", "normalizers", "taxonomies")]
        P1 = self.rule(self.p, p)
        self.p.publish(P1, operation_id="parser1")
        N1 = self.rule(self.n, n, deps=[P1])
        self.n.publish(N1, operation_id="normalization1")
        T = self.rule(self.t, t, deps=[N1])
        P2 = self.rule(self.p, {**p, "version": "1.1.0"})
        other = self.session(store=self.open())
        def advance(ctx):
            if ctx["candidate"]["ref"] == T:
                self.assertEqual({N1["digest"], P1["digest"]},
                                 {r["ref"]["digest"] for r in ctx["dependency_closure"]})
                other.publish(P2, expected_head=P1, operation_id="parser2")
            return verdict()
        self.gate = advance
        self.check_error("knowledge.dependency_stale", self.t.publish, T, operation_id="race")
        self.assertEqual(N1, self.n.head("rule", n["id"]))
        self.assertIsNone(self.t.head("rule", t["id"]))
        self.assertEqual(P1, self.n.read(N1)["dependencies"][0])
        self.assertEqual(p, self.p.read(P1)["content"])
        # The first preflight also rejects without invoking the domain gate.
        called = []
        self.gate = lambda ctx: called.append(ctx) or verdict()
        self.check_error("knowledge.dependency_stale", self.t.publish, T, operation_id="later")
        self.assertEqual([], called)

    def test_downstream_gate_sees_competing_current_rule_families(self):
        data = baseline_rules().to_dict()
        p, n, t = [copy.deepcopy(data[k][0]) for k in ("parsers", "normalizers", "taxonomies")]
        seen = []
        self.gate = lambda ctx: seen.append(ctx) or verdict()
        P = self.rule(self.p, p)
        self.p.publish(P, operation_id="p")
        N = self.rule(self.n, n, deps=[P])
        self.n.publish(N, operation_id="n")
        T = self.rule(self.t, t, deps=[N])
        self.t.publish(T, operation_id="t")
        for s, doc, original, upstream in ((self.n, n, N, P), (self.t, t, T, N)):
            alt = self.rule(s, {**doc, "id": "another.family"}, deps=[upstream])
            s.publish(alt, operation_id="other")
            self.assertEqual([original], [peer["ref"] for peer in seen[-1]["peers"]])

    def test_failed_gate_durable_repairable_no_publication(self):
        missing=self.rule(self.p,baseline_rules().to_dict()["parsers"][0],controls=False)
        self.check_error("knowledge.no_controls",self.p.publish,missing,operation_id="no-controls")
        a=self.asset(op="A",content={"alt":"a"}); b=self.asset(op="B",content={"alt":"b"})
        self.gate=lambda _:verdict(False)
        self.check_error("knowledge.gate_rejected",self.p.publish,a,operation_id="reject")
        self.check_error("knowledge.gate_rejected",self.p.operation,"reject")
        self.assertEqual("rejected",self.p.history(id="kv")[-1]["outcome"])
        self.assertIsNone(self.p.head("component","kv"))
        self.gate=lambda _:verdict()
        self.check_error("knowledge.gate_rejected",self.session(store=self.open(False)).publish,a,operation_id="reject")
        self.p.publish(b,operation_id="repair")
        self.check_error("knowledge.version_conflict",self.p.publish,a,expected_head=b,operation_id="again")
        self.assertEqual(b,self.p.head("component","kv"))

    def test_malformed_throwing_or_mutating_gate(self):
        a=self.asset()
        self.gate=lambda _:{"passed":True}
        self.check_error("knowledge.gate_invalid",self.p.publish,a,operation_id="invalid")
        def throwing(_):
            raise RuntimeError("sensitive-example")
        self.gate=throwing
        self.check_error("knowledge.gate_unavailable",self.p.publish,a,operation_id="retryable")
        self.assertEqual([],self.reader.list_published())
        def consuming(ctx):
            ctx["candidate"]["ref"]["id"]="unrelated"
            ctx["candidate"]["content"].clear()
            return verdict()
        self.gate=consuming
        self.assertEqual(a,self.p.publish(a,operation_id="pass"))
        self.assertEqual({"op":"split"},self.p.read(a)["content"])

    def test_simultaneous_cas_and_lost_ack_restart(self):
        drafts=[self.asset(content={"a":i},op="stage"+str(i)) for i in range(2)]
        sessions=[self.session(store=self.open()) for _ in drafts]
        barrier=threading.Barrier(2)
        def gate(_):
            barrier.wait(15)
            return verdict()
        self.gate=gate
        def attempt(i):
            try:
                return sessions[i].publish(drafts[i],operation_id="pub"+str(i))
            except KnowledgeError as exc:
                self.assertEqual("knowledge.head_conflict",exc.code)
                return None
        with ThreadPoolExecutor(2) as pool:
            outcomes=list(pool.map(attempt,range(2)))
        win,=[i for i,val in enumerate(outcomes) if val is not None]
        reopened=self.session(store=self.open(False))
        self.assertEqual(drafts[win],reopened.head("component","kv"))
        self.assertEqual(drafts[win],reopened.publish(drafts[win],operation_id="pub"+str(win)))
        self.assertEqual(1,len(reopened.list_published()))

    def test_concurrent_redelivery_same_operation_one_effect_and_audit(self):
        sessions = [self.session(store=self.open()) for _ in range(2)]
        def observe(session):
            return session.record_evidence("same", kind="observation", content={"same": 1},
                                           operation_id="duplicate.observe")
        with ThreadPoolExecutor(2) as pool:
            a, b = pool.map(observe, sessions)
        self.assertEqual(a, b)
        self.assertEqual(1, len(self.p.history(kind="observation")))
        candidate = self.asset(evidence=[a])
        barrier = threading.Barrier(2)
        def gate(ctx):
            barrier.wait(15)
            return verdict()
        self.gate = gate
        with ThreadPoolExecutor(2) as pool:
            a, b = pool.map(lambda s: s.publish(candidate, operation_id="duplicate.publish"), sessions)
        self.assertEqual((candidate, candidate), (a, b))
        self.assertEqual(1, self.reader.snapshot())
        self.assertEqual(1, len([e for e in self.p.history() if e["action"] == "release.publish"]))

    def test_independent_peer_or_permission_change_during_validation(self):
        p=baseline_rules().to_dict()["parsers"][0]
        a=self.rule(self.p,p)
        peer=self.rule(self.p,{**p,"id":"other.parser"})
        other=self.session(store=self.open())
        def insert_peer(ctx):
            if ctx["candidate"]["ref"]==a:
                other.publish(peer,operation_id="peer")
            return verdict()
        self.gate=insert_peer
        self.check_error("knowledge.impact_changed",self.p.publish,a,operation_id="attempt")
        self.assertIsNone(self.p.head("rule",p["id"]))
        def revoke(_):
            self.policy=lambda _p,act,_ref:act!="release.publish"
            return verdict()
        self.gate=revoke
        self.check_error("knowledge.denied",self.p.publish,a,operation_id="attempt")
        self.assertEqual(1,self.reader.snapshot())

    def test_process_crash_before_receipt_rolls_back_evidence_and_release_head(self):
        a=self.asset()
        script="""
import json,os,sys
from ares_core.knowledge_registry import KnowledgeRegistry,PostgreSQLKnowledgeRegistry
kind,path,scope,ref,mode=sys.argv[1:]
gate=lambda _:dict(passed=True,validator='test',policy='test',checks=dict.fromkeys(('positive','negative','boundary','regression'),True))
reg=(PostgreSQLKnowledgeRegistry(os.environ['ARES_TEST_POSTGRES_DSN'],schema=path,gate=gate) if kind=='pg' else KnowledgeRegistry(path,gate=gate))
s=reg.session(json.loads(scope),'test.svc',roles=('owner',),domain='parser')
s._record=lambda *a,**k:os._exit(89)
if mode=='ev': s.record_evidence('crash',kind='observation',content={'n':1},operation_id='bad')
else: s.publish(json.loads(ref), operation_id='bad')
"""
        for mode in ("ev","pub"):
            proc=subprocess.run([sys.executable,"-c",script,"pg" if self.pg else "sqlite",
                self.schema if self.pg else str(self.path),json.dumps(self.scope),json.dumps(a),mode],
                capture_output=True,text=True,timeout=30)
            self.assertEqual(89,proc.returncode,proc.stderr)
        s=self.session(store=self.open())
        self.check_error("knowledge.not_found",s.operation,"bad")
        self.assertIsNone(s.head("component","kv"))
        self.assertEqual(["candidate.stage"],[e["action"] for e in s.history()])
        e=s.record_evidence("crash",kind="observation",content={"n":2},operation_id="recover")
        self.assertEqual({"n":2},s.read_evidence(e)["content"])
        self.assertEqual(a,s.publish(a,operation_id="recover.publish"))


class SQLiteRegistry(Contract,unittest.TestCase):
    def test_private_file_mode_unsafe_symlink_and_migration_checks(self):
        self.assertEqual(0,self.path.stat().st_mode&0o077)
        link=self.path.parent/"link"
        link.symlink_to(self.path)
        self.check_error("knowledge.unsafe_storage",KnowledgeRegistry,link)
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE k01_migrations SET checksum='changed'")
        self.check_error("knowledge.migration_mismatch",KnowledgeRegistry,self.path)


@unittest.skipUnless(DSN,"explicit isolated ARES_TEST_POSTGRES_DSN required")
class PostgreSQLRegistry(Contract,unittest.TestCase):
    pg=True

    def test_explicit_migrations_idempotency_checksum_and_private_schema(self):
        import psycopg
        from psycopg import sql
        migrate_knowledge_postgres(DSN,schema=self.schema)
        self.check_error("knowledge.schema",PostgreSQLKnowledgeRegistry,DSN,schema="public")
        self.check_error("knowledge.storage_unavailable",PostgreSQLKnowledgeRegistry,DSN,schema="absent_"+uuid4().hex)
        with psycopg.connect(DSN) as db:
            db.execute(sql.SQL("UPDATE {}.k01_migrations SET checksum='changed'").format(sql.Identifier(self.schema)))
        self.check_error("knowledge.migration_mismatch",PostgreSQLKnowledgeRegistry,DSN,schema=self.schema)
        self.check_error("knowledge.migration_mismatch",migrate_knowledge_postgres,DSN,schema=self.schema)
