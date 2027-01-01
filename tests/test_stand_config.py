"""Actual owner-local stand configuration reconciliation; no live provider calls."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sqlite3
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest import TestCase, skipUnless
from uuid import uuid4

from ares_core.contracts import canonical_json
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import CONFIG, RuntimeStand
from ares_core.stand_config import ConfigError, DB_NAME, StandConfig


def op():
    return str(uuid4())


@skipUnless(runtime_binary(), "actual Rust executable required")
class StandConfigTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "stand"
        self.binary = runtime_binary()
        stand = RuntimeStand.create(self.root, "operator.fixture", demo_profile=True, runtime_binary=self.binary)
        try:
            self.scope, self.source, self.operator = stand.scope, stand.source, stand.operator_id
        finally:
            stand.close()
        self.original_bytes = (self.root / CONFIG).read_bytes()
        self.original = json.loads(self.original_bytes)
        self.ctl = self.open()
        self.init_id = op()
        self.assertEqual(self.ctl.initialize(operation_id=self.init_id)["generation"], 0)

    def open(self, **kw):
        return StandConfig(self.root, **{"scope": self.scope, "source": self.source, "operator_id": self.operator,
                                        "runtime_binary": self.binary, **kw})

    def change(self, secs):
        doc = deepcopy(self.original)
        doc["policy"]["ttl_seconds"] = secs
        return doc

    def stage(self, generation=0, doc=None, oid=None):
        return self.ctl.stage(doc, expected_generation=generation, operation_id=oid or op())

    def select(self, revision, generation=0, oid=None, rollback=False):
        return self.ctl.select(revision, expected_generation=generation, operation_id=oid or op(), rollback=rollback)

    def observe(self, generation, oid=None):
        return self.ctl.observe(expected_generation=generation, operation_id=oid or op())

    def baseline(self):
        base = self.stage()["revision"]
        self.select(base)
        proof = self.observe(1)
        self.assertEqual(proof["status"], "matching")
        return base, proof

    def fixture_external_config(self, config):
        # Fixture changes the owner-controlled file explicitly, not a product
        # executor nor a supported live stand reconfiguration procedure.
        (self.root / CONFIG).write_bytes(canonical_json(config))

    def bytes(self):
        return {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()}

    def test_desired_and_observed_are_distinct_exact_restart_readback(self):
        self.assertEqual(self.ctl.status()["status"], "no_desired")
        self.assertEqual(self.ctl.initialize(operation_id=self.init_id)["generation"], 0)
        stage_id, select_id, observe_id = op(), op(), op()
        a = self.stage(oid=stage_id)
        self.assertFalse(a["selected"])
        self.assertIsNone(self.ctl.status()["desired_revision"])
        selected = self.select(a["revision"], oid=select_id)
        self.assertFalse(selected["applied"])
        self.assertFalse(selected["executor_dispatched"])
        self.assertEqual(self.ctl.status()["status"], "not_observed")
        seen = self.observe(1, observe_id)
        self.assertEqual(seen["status"], "matching")
        self.assertEqual(seen["readiness"], "not_probed")
        self.assertEqual(seen["actual_config_digest"], a["config_digest"])
        self.assertEqual(seen["actual_runtime_digest"], self.original["runtime_sha256"])
        self.assertEqual(seen["observed_revision"], a["revision"])
        reopened = self.open()
        self.assertEqual(reopened.operation(stage_id), a)
        self.assertEqual(reopened.operation(select_id), selected)
        self.assertEqual(reopened.operation(observe_id), seen)
        self.assertEqual(reopened.revision(a["revision"])["body"]["config"], self.original)
        self.assertEqual(reopened.status()["last_matching_revision"], a["revision"])
        self.assertEqual((self.root / CONFIG).read_bytes(), self.original_bytes)
        with RuntimeStand.open(self.root, runtime_binary=self.binary) as stand:
            self.assertEqual(stand.policy.ttl_seconds, self.original["policy"]["ttl_seconds"])

    def test_retry_receipts_before_stale_cas_no_reapplication(self):
        a_op, sel_op, obs_op = op(), op(), op()
        a = self.stage(oid=a_op)
        selected = self.select(a["revision"], oid=sel_op)
        old = self.observe(1, obs_op)
        b = self.stage(1, self.change(123))
        self.select(b["revision"], 1)
        self.assertEqual(self.ctl.status()["status"], "observation_stale")
        # Readback of already committed requests survives desired advance.
        self.assertEqual(self.ctl.stage(expected_generation=0, operation_id=a_op), a)
        self.assertEqual(self.ctl.select(a["revision"], expected_generation=0, operation_id=sel_op), selected)
        self.assertEqual(self.ctl.observe(expected_generation=1, operation_id=obs_op), old)
        self.assertEqual(self.ctl.status()["generation"], 2)
        with self.assertRaisesRegex(ConfigError, "operation_conflict"):
            self.ctl.stage(self.change(99), expected_generation=0, operation_id=a_op)
        with self.assertRaisesRegex(ConfigError, "stale_generation"):
            self.observe(1)
        self.assertEqual(self.ctl.status()["recorded_observation"]["observation_sequence"], old["observation_sequence"])

    def test_two_independent_writers_same_generation_and_stale_parent(self):
        a = self.stage(doc=self.change(100))
        b = self.stage(doc=self.change(200))
        barrier = Barrier(2)
        def select(which):
            barrier.wait()
            try:
                return self.open().select(which, expected_generation=0, operation_id=op())
            except ConfigError as exc:
                return str(exc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(select, (a["revision"], b["revision"])))
        winners = [r for r in results if type(r) is dict]
        losers = [r for r in results if type(r) is str]
        self.assertEqual(len(winners), 1)
        self.assertEqual(len(losers), 1)
        self.assertIn(losers[0], ("config.stand_busy", "config.stale_generation"))
        self.assertEqual(self.ctl.status()["generation"], 1)
        other = b["revision"] if winners[0]["desired_revision"] == a["revision"] else a["revision"]
        with self.assertRaisesRegex(ConfigError, "stale_generation"):
            self.select(other)
        with self.assertRaisesRegex(ConfigError, "stale_parent"):
            self.select(other, 1)
        with self.assertRaisesRegex(ConfigError, "rollback_unobserved"):
            self.select(other, 1, rollback=True)

    def test_actual_drift_matching_and_explicit_rollback_is_not_execution(self):
        a, _ = self.baseline()
        changed = self.change(123)
        self.fixture_external_config(changed)
        self.assertEqual(self.ctl.status()["status"], "observation_stale")
        drift = self.observe(1)
        self.assertEqual(drift["status"], "drift")
        self.assertIsNone(drift["observed_revision"])
        self.assertEqual(self.ctl.status()["last_matching_revision"], a)
        b = self.stage(1)["revision"]
        self.select(b, 1)
        self.assertEqual(self.observe(2)["status"], "matching")
        rollback = self.select(a, 2, rollback=True)
        self.assertEqual(rollback["action"], "rollback")
        self.assertFalse(rollback["applied"])
        self.assertEqual(json.loads((self.root / CONFIG).read_bytes()), changed)
        self.assertEqual(self.ctl.status()["status"], "observation_stale")
        drift = self.observe(3)
        self.assertEqual(drift["status"], "drift")
        self.assertEqual(drift["observed_revision"], b)
        self.assertEqual(self.ctl.status()["last_matching_revision"], b)
        self.fixture_external_config(self.original)
        self.assertEqual(self.observe(3)["status"], "matching")
        self.assertEqual(self.ctl.status()["last_matching_revision"], a)

    def test_malformed_secret_unknown_scope_and_file_approval(self):
        before = self.bytes()
        doc = deepcopy(self.original); doc["api_key"] = "not-allowed"
        with self.assertRaisesRegex(ConfigError, "invalid_stand_document"):
            self.stage(doc=doc)
        self.assertEqual(self.bytes(), before)
        doc = deepcopy(self.original); doc["source"] = "another.source"
        with self.assertRaisesRegex(ConfigError, "scope_denied"):
            self.stage(doc=doc)
        for kw in ({"operator_id": op()}, {"scope": {**self.scope, "tenant_id": op()}}, {"source": "another.source"}):
            with self.subTest(kw=kw), self.assertRaisesRegex(ConfigError, "scope_denied"):
                self.open(**kw).status()
        p = self.root.parent / "candidate.json"
        p.write_bytes(canonical_json(self.change(456))); sha = hashlib.sha256(p.read_bytes()).hexdigest()
        p.chmod(0o644)
        with self.assertRaisesRegex(ConfigError, "document_unavailable"):
            self.ctl.stage_file(p, sha256=sha, expected_generation=0, operation_id=op())
        p.chmod(0o600)
        with self.assertRaisesRegex(ConfigError, "document_digest"):
            self.ctl.stage_file(p, sha256="0"*64, expected_generation=0, operation_id=op())
        r = self.ctl.stage_file(p, sha256=sha, expected_generation=0, operation_id=op())
        body=self.ctl.revision(r["revision"])["body"]
        self.assertEqual(body["config"]["policy"]["ttl_seconds"],456)
        self.assertEqual(body["approved_file_sha256"],sha)
        self.assertEqual(body["origin"],"approved_file")

    def test_actual_binary_missing_mismatch_and_no_false_readiness(self):
        a = self.stage()["revision"]; self.select(a)
        absent = self.open(runtime_binary=self.root.parent/"missing")
        r = absent.observe(expected_generation=1, operation_id=op())
        self.assertEqual(r["status"],"binary_unavailable")
        self.assertIsNone(r["actual_runtime_digest"])
        self.assertIsNone(r["observed_revision"])
        fake = self.root.parent / "different-runtime"
        fake.write_bytes(b"not executed"); fake.chmod(0o700)
        mismatch = self.open(runtime_binary=fake).observe(expected_generation=1, operation_id=op())
        self.assertEqual(mismatch["status"],"binary_mismatch")
        self.assertEqual(mismatch["actual_runtime_digest"],hashlib.sha256(fake.read_bytes()).hexdigest())
        self.assertEqual(mismatch["readiness"],"not_probed")
        self.assertIsNone(self.ctl.status()["last_matching_revision"])
        self.assertEqual(self.observe(1)["status"],"matching")

    def test_status_exact_readonly_and_busy_uncheckpointed_state(self):
        a, r = self.baseline()
        before = self.bytes()
        self.assertEqual(self.ctl.status()["current_binary_status"], "not_probed")
        self.assertEqual(self.ctl.revision(a)["revision"], a)
        self.assertEqual(self.ctl.operation(r["operation_id"]), r)
        self.assertEqual(self.bytes(), before)
        with RuntimeStand.open(self.root, runtime_binary=self.binary):
            with self.assertRaisesRegex(ConfigError, "stand_busy"):
                self.ctl.status()
        wal = self.root / (DB_NAME+"-wal")
        wal.write_bytes(b"uncertain-committed-state"); wal.chmod(0o600)
        before = self.bytes()
        with self.assertRaisesRegex(ConfigError, "uncheckpointed_state"):
            self.ctl.status()
        self.assertEqual(self.bytes(),before)
        wal.unlink()

    def test_damaged_observation_and_operation_receipts_fail_closed(self):
        a,r=self.baseline()
        with sqlite3.connect(self.root/DB_NAME) as db:
            db.execute("UPDATE operations SET receipt='{}' WHERE id=?", (r["operation_id"],))
            db.execute("UPDATE observations SET body='{}' WHERE sequence=?", (r["observation_sequence"],))
        with self.assertRaisesRegex(ConfigError,"receipt_integrity"):
            self.ctl.operation(r["operation_id"])
        with self.assertRaisesRegex(ConfigError,"receipt_integrity"):
            self.ctl.observe(expected_generation=1,operation_id=r["operation_id"])
        with self.assertRaisesRegex(ConfigError,"observation_integrity"):
            self.ctl.status()
        b=self.stage(1,self.change(777))["revision"]; self.select(b,1)
        with self.assertRaisesRegex(ConfigError,"observation_integrity"):
            self.select(a,2,rollback=True)
        self.assertEqual((self.root/CONFIG).read_bytes(), self.original_bytes)

    def test_actual_cli_admin_status_raw_free(self):
        self.baseline()
        proc = subprocess.run([sys.executable,"-m","ares_core.stand_config","--root",str(self.root),
            "--scope-json",json.dumps(self.scope),"--source",self.source,"--operator-id",self.operator,
            "--runtime",str(self.binary),"status"], capture_output=True, timeout=30, check=True)
        report=json.loads(proc.stdout)
        self.assertEqual(report["status"],"matching")
        self.assertEqual(report["readiness"],"not_probed")
        self.assertEqual(report["config_executor"],"not_implemented")
        self.assertNotIn(str(self.root),proc.stdout.decode())
        self.assertEqual(report["distributed_health"],"unavailable")

if __name__ == "__main__":
    import unittest
    unittest.main()
