"""Operator approval, bounded immutable file intake, real F07/K06 local proof."""
from dataclasses import replace
import hashlib
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest import mock
from uuid import uuid4

from ares_core.bundle_registry import BundleError, BundleRegistry
from ares_core.contracts import canonical_json, load_json
from ares_core.domains import SOURCE, baseline_examples, baseline_record, baseline_rules, demo_scope
from ares_core.f07_pilot import RustRuntime, runtime_binary
from ares_core.fixture_ingress import FixtureApproval, FixtureError, FixtureIngress
from ares_core.research_reconcile import ResearchReconciler
from ares_core.runtime_flow import BufferLimit, FlowPolicy, RuntimeFlow
from ares_core.state import SQLiteStateStore


def uid():
    return str(uuid4())


def digest(value):
    return hashlib.sha256(value).hexdigest()


@unittest.skipUnless(os.name == "posix", "Local POSIX path boundary")
class FixtureIngressTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)
        self.inputs = self.d / "inputs"
        self.inputs.mkdir()
        self.actor = uid()
        self.scope = demo_scope()
        self.now = 10
        self.evaluated = []
        self.bootstrapped = True
        self.open()

    def open(self, policy=FlowPolicy()):
        def pin(scope, source):
            if not self.bootstrapped:
                raise BundleError("activation.none")
            return {"scope": scope, "source_id": source, "bundle_id": "1" * 64,
                    "artifact_digest": "2" * 64, "runtime_version": "1.0.0"}
        def evaluate(pin, raw, scope, source, observation_id):
            self.evaluated.append(raw)
            return {"outcome": "unknown_format", "diagnostics": ["parser.no_match"],
                    "matched_parsers": [], "event": None}
        self.flow = RuntimeFlow(self.d / "flow.db", self.d / "events", pin, evaluate,
                                policy=policy, clock=lambda: self.now)
        self.addCleanup(self.flow.close)
        self.ingress = FixtureIngress(self.d / "uploads.db", self.inputs, self.flow,
                                      scope=self.scope, source=SOURCE, operator_id=self.actor)

    def write(self, raw, path="sample.log", **changes):
        (self.inputs / path).write_bytes(raw)
        approval = FixtureApproval(self.scope, SOURCE, uid(), self.actor, digest(raw),
                                   "synthetic_fixture", True, 16_384, 8)
        return replace(approval, **changes)

    def assert_unchanged(self):
        self.assertEqual(self.flow.report(self.scope, SOURCE)["accepted"], 0)
        self.assertEqual(self.evaluated, [])
        self.assertFalse((self.d / "uploads.db").exists())

    def test_explicit_approval_scope_class_digest_before_effects(self):
        approval = self.write(b"private_marker")
        wrong_scope = {**self.scope, "tenant_id": uid()}
        cases = [replace(approval, local_processing_authorized=False),
                 replace(approval, classification="customer"), replace(approval, source="other"),
                 replace(approval, scope=wrong_scope), replace(approval, principal_id=uid()),
                 replace(approval, expected_sha256="NOT_A_DIGEST"),
                 replace(approval, max_file_bytes=True), replace(approval, max_rows=129)]
        with mock.patch("ares_core.fixture_ingress._read_local", side_effect=AssertionError("No access")):
            for bad in cases:
                with self.subTest(bad=bad.classification), self.assertRaises(FixtureError):
                    self.ingress.ingest_file(bad, "sample.log")
        with self.assertRaisesRegex(FixtureError, "fixture.digest_mismatch"):
            self.ingress.ingest_file(replace(approval, expected_sha256="a"*64), "sample.log")
        self.assert_unchanged()

    def test_no_traversal_symlink_or_fifo(self):
        approval = self.write(b"private_marker")
        outside = self.d / "outside.log"
        outside.write_bytes(b"private_marker")
        (self.inputs / "alias").symlink_to(outside)
        (self.inputs / "dir_alias").symlink_to(self.d, target_is_directory=True)
        os.link(outside, self.inputs / "hardlink")
        os.mkfifo(self.inputs / "fifo")
        for path in ("../outside.log", str(outside), "alias", "dir_alias/outside.log",
                     "fifo", "hardlink", "./sample.log", "foo//sample.log"):
            with self.subTest(path=path), self.assertRaises(FixtureError):
                self.ingress.ingest_file(approval, path)
        self.assert_unchanged()

    def test_encoding_size_count_all_preflight_no_partial(self):
        for data, opts, code in [
            (b"", {}, "fixture.file_size"),
            (b"valid\n\xff", {}, "fixture.encoding"),
            (b"valid\n" + b"x"*4097, {}, "fixture.row_size"),
            (b"a\nb\nc", {"max_rows": 2}, "fixture.row_limit"),
            (b"abcd", {"max_file_bytes": 3}, "fixture.file_size")]:
            with self.subTest(code=code):
                approval = self.write(data, **opts)
                with self.assertRaisesRegex(FixtureError, code):
                    self.ingress.ingest_file(approval, "sample.log")
                self.assert_unchanged()

    def test_lf_framing_no_inference_and_safe_reports(self):
        raw = b"\xef\xbb\xbf marker \r\n\n" + "текст".encode() + b"\n"
        approval = self.write(raw)
        report = self.ingress.ingest_file(approval, "sample.log")
        self.assertEqual(self.evaluated, ["\ufeff marker \r", "", "текст"])
        self.assertEqual(report["status"], "ingested")
        self.assertEqual(report["outcomes"], {"unknown_format": 3})
        self.assertEqual(report["new_observations"], 3)
        self.assertEqual(report["manifest"]["file_sha256"], digest(raw))
        self.assertEqual(report["manifest"]["row_count"], 3)
        self.assertTrue(report["manifest"]["local_processing_authorized"])
        self.assertFalse(report["manifest"]["external_transfer_authorized"])
        public = canonical_json(report)
        for forbidden in (b"marker", "текст".encode(), b"sample.log", b"inputs"):
            self.assertNotIn(forbidden, public)
            self.assertNotIn(forbidden, (self.d / "uploads.db").read_bytes())
        # Retry uses exact same row identities, not a second evaluator run.
        retry = self.ingress.ingest_file(approval, "sample.log")
        self.assertEqual(len(self.evaluated), 3)
        self.assertEqual(retry["duplicate_deliveries"], 3)
        self.assertEqual([x["observation_id"] for x in retry["rows"]],
                         [x["observation_id"] for x in report["rows"]])

    def test_wholly_new_source_without_active_bundle_blocked_then_retry(self):
        self.bootstrapped = False
        approval = self.write(b"one")
        report = self.ingress.ingest_file(approval, "sample.log")
        self.assertEqual((report["status"], report["stop_reason"], report["acknowledged"]),
                         ("blocked", "source.not_bootstrapped", 0))
        self.assertFalse(self.evaluated)
        self.bootstrapped = True
        self.assertEqual(self.ingress.ingest_file(approval, "sample.log")["acknowledged"], 1)

    def test_backpressure_and_changed_suffix_after_restart(self):
        policy = FlowPolicy(source=BufferLimit(1, 4096), ttl_seconds=2, overflow="backpressure")
        self.flow.close()
        self.open(policy)
        approval = self.write(b"one\ntwo")
        first = self.ingress.ingest_file(approval, "sample.log")
        self.assertEqual((first["status"], first["stop_reason"], first["next_position"]),
                         ("partial", "backpressure", 1))
        obs = first["rows"][0]["observation_id"]
        self.flow.close()
        self.open(policy)
        changed = self.write(b"one\nchanged", upload_id=approval.upload_id)
        with self.assertRaisesRegex(FixtureError, "fixture.upload_conflict"):
            self.ingress.ingest_file(changed, "sample.log")
        self.now = 13  # Old retained input expires; resume identical original.
        self.write(b"one\ntwo")
        last = self.ingress.ingest_file(approval, "sample.log")
        self.assertEqual(last["status"], "ingested")
        self.assertEqual((last["duplicate_deliveries"], last["new_observations"]), (1, 1))
        self.assertEqual(last["rows"][0]["observation_id"], obs)
        self.assertEqual(last["rows"][0]["availability"], "expired")
        self.assertEqual(self.evaluated, ["one", "two"])

    def test_journal_metadata_limit_and_private_mode(self):
        with mock.patch("ares_core.fixture_ingress.MAX_UPLOAD_MANIFESTS", 1):
            first = self.write(b"one")
            self.assertEqual(self.ingress.ingest_file(first, "sample.log")["acknowledged"], 1)
            other = self.write(b"two")
            with self.assertRaisesRegex(FixtureError, "fixture.upload_manifest_limit"):
                self.ingress.ingest_file(other, "sample.log")
            self.write(b"one")
            self.assertEqual(self.ingress.ingest_file(first, "sample.log")["duplicate_deliveries"], 1)
        (self.d / "uploads.db").chmod(0o644)
        with self.assertRaisesRegex(FixtureError, "fixture.journal_unavailable"):
            self.ingress.ingest_file(first, "sample.log")

    def test_evicted_earlier_row_not_reported_retained(self):
        self.flow.close()
        self.open(FlowPolicy(source=BufferLimit(1, 4096), overflow="evict_oldest"))
        result = self.ingress.ingest_file(self.write(b"one\ntwo"), "sample.log")
        self.assertEqual([x["availability"] for x in result["rows"]], ["evicted", "retained"])


@unittest.skipUnless(os.name == "posix", "Local POSIX path boundary")
class FixtureIngressRustTests(unittest.TestCase):
    def test_actual_admitted_rust_known_and_unknown_to_k06_without_model(self):
        binary = runtime_binary()
        if binary is None:
            if os.getenv("ARES_RUNTIME_BIN"):
                self.fail("configured ARES_RUNTIME_BIN unavailable")
            self.skipTest("Build Rust runtime to exercise the actual F07 adapter")
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            scope, actor = demo_scope(), uid()
            runtime = RustRuntime(binary)
            registry = BundleRegistry(d / "bundles.db", runtime.gate)
            examples = baseline_examples()
            suite = registry.freeze_examples(scope, SOURCE, examples)
            admitted = registry.admit(scope, SOURCE, baseline_rules(), suite)
            registry.activate(scope, SOURCE, admitted["bundle_id"], None, uid())

            def evaluator(pin, raw, sc, source, oid):
                return runtime.evaluate(registry.artifact(pin), [{"raw": raw, "scope": sc,
                                        "source": source, "observation_id": oid}])[0]
            data = (baseline_record(user="approved-fixture-user", bytes="200") +
                    "\nnovel fixture shape with PRIVATE_TEST_MARKER\n").encode()
            inputs = d / "input"
            inputs.mkdir()
            (inputs / "fixture.log").write_bytes(data)
            approval = FixtureApproval(scope, SOURCE, uid(), actor, digest(data),
                                       "synthetic_fixture", True, 4096, 2)
            with RuntimeFlow(d / "flow.db", d / "events", registry.pin, evaluator) as flow:
                result = FixtureIngress(d / "uploads.db", inputs, flow, scope=scope, source=SOURCE,
                                        operator_id=actor).ingest_file(approval, "fixture.log")
                self.assertEqual(result["outcomes"], {"complete": 1, "unknown_format": 1})
                self.assertEqual([r["availability"] for r in result["rows"]],
                                 ["released_complete", "retained"])
                self.assertTrue(all(r["bundle_id"] == admitted["bundle_id"] for r in result["rows"]))
                known, unknown = [r["observation_id"] for r in result["rows"]]
                self.assertEqual(flow.history(scope, known)[0]["event"]["core"]["subject"], "approved-fixture-user")
                self.assertIsNone(flow.history(scope, unknown)[0]["event"])
                with SQLiteStateStore(d / "state.db") as store:
                    owner = store.session(scope, actor)
                    reconcile = ResearchReconciler(owner, flow)
                    [pending] = reconcile.collect(SOURCE)
                    self.assertEqual((pending["observation_id"], pending["owner_domain"], pending["status"]),
                                     (unknown, "parser", "awaiting_plan"))
                    self.assertIsNone(pending["task_ref"])
                    self.assertEqual(reconcile.collect(SOURCE), [])
                    self.assertEqual(reconcile.lookup(unknown, 1), pending)
                    self.assertNotIn(b"PRIVATE_TEST_MARKER", canonical_json(pending))
                self.assertNotIn(b"PRIVATE_TEST_MARKER", canonical_json(result))
                self.assertNotIn(b"approved-fixture-user", canonical_json(result))
                export = flow.export(scope, SOURCE, uid(), [known])
                self.assertEqual(export["count"], 1)
                self.assertNotIn(b"PRIVATE_TEST_MARKER", (d / "events" / export["filename"]).read_bytes())

    def test_standalone_cli_runtime_stand_restart_and_metadata_backpressure(self):
        from ares_core.runtime_stand import RuntimeStand
        binary = runtime_binary()
        if binary is None:
            if os.getenv("ARES_RUNTIME_BIN"):
                self.fail("configured ARES_RUNTIME_BIN unavailable")
            self.skipTest("Build Rust runtime to exercise the actual F07 CLI")
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            root, scope = d / "stand", demo_scope()
            with RuntimeStand.create(root, SOURCE, scope=scope, runtime_binary=binary,
                                     max_observations=2, demo_profile=True) as stand:
                pin = stand.admit_native(baseline_rules(), baseline_examples())
                stand.activate_native(pin["bundle_id"], None, uid())
            inputs = d / "inputs"
            inputs.mkdir()
            raw = (baseline_record() + "\nnovel PRIVATE_TEST_MARKER shape\n").encode()
            (inputs / "fixture.log").write_bytes(raw)
            args = [sys.executable, "-m", "ares_core.fixture_ingress",
                    "--stand-root", str(root), "--runtime-bin", str(binary),
                    "--input-root", str(inputs), "--file", "fixture.log",
                    "--upload-id", uid(), "--sha256", digest(raw),
                    "--classification", "synthetic_fixture", "--approve-local-processing",
                    "--max-file-bytes", "4096", "--max-rows", "2",
                    "--scope-json", canonical_json(scope).decode(), "--source", SOURCE]

            def cli(argv, status):
                proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
                self.assertEqual(proc.returncode, status, proc.stdout)
                self.assertNotIn(b"PRIVATE_TEST_MARKER", proc.stdout)
                return load_json(proc.stdout)
            first = cli(args, 0)
            self.assertEqual(first["outcomes"], {"complete": 1, "unknown_format": 1})
            duplicate = cli(args, 0)
            self.assertEqual(duplicate["duplicate_deliveries"], 2)
            self.assertEqual([r["observation_id"] for r in first["rows"]],
                             [r["observation_id"] for r in duplicate["rows"]])
            other = list(args)
            other[other.index("--upload-id") + 1] = uid()
            refused = cli(other, 3)
            self.assertEqual((refused["stop_reason"], refused["acknowledged"]),
                             ("storage.metadata_limit", 0))
            with RuntimeStand.open(root, runtime_binary=binary) as stand:
                [pending] = stand.collect()
                self.assertEqual((pending["status"], pending["task_ref"]), ("awaiting_plan", None))
                self.assertEqual(stand.status()["runtime"]["accepted"], 2)
