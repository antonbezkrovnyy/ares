"""F07 flow fault injection; isolates IO/lifecycle from the Rust gate."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock
from uuid import uuid4

from ares_core.contracts import load_json
from ares_core.domains import SOURCE, baseline_record, baseline_rules, demo_scope, evaluate, RuleSet, ref
from ares_core.runtime_flow import BufferLimit, FlowError, FlowPolicy, RuntimeFlow


def uid():
    return str(uuid4())


class SimulatedCrash(BaseException):
    pass


class RuntimeFlowTests(TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.scope = demo_scope()
        self.now = 1000
        self.rules = baseline_rules()
        self.bundles = {self.rules.digest: self.rules}
        self.invocations = []
        self.policy = FlowPolicy()
        self.evaluator = self.evaluate
        self.flow = self.open()
        self.addCleanup(lambda: self.flow.close())

    def pin(self, scope, source):
        return {"scope": scope, "source_id": source, "bundle_id": self.rules.digest,
                "artifact_digest": self.rules.digest, "runtime_version": "1.0.0"}

    def evaluate(self, pin, raw, scope, source, observation):
        self.invocations.append(pin["bundle_id"])
        return evaluate(self.bundles[pin["bundle_id"]], raw, scope, source, observation)

    def open(self):
        return RuntimeFlow(self.root / "flow.db", self.root / "out", self.pin, self.evaluator,
                           policy=self.policy, clock=lambda: self.now)

    def restart(self):
        self.flow.close()
        self.flow = self.open()

    def ingest(self, raw, upload=None, pos=0, scope=None, source=SOURCE):
        return self.flow.ingest(scope or self.scope, source, upload or uid(), pos, raw)

    def new_bundle(self):
        data = self.rules.to_dict()
        normalizer = data["normalizers"][0]
        normalizer["version"] = "1.1.0"
        next(f for f in normalizer["fields"] if f["name"] == "action")["mapping"]["write"] = "write"
        taxonomy = data["taxonomies"][0]
        taxonomy["version"] = "1.1.0"
        taxonomy["normalization"] = ref(normalizer)
        write = deepcopy(taxonomy)
        write.update(id="synthetic.document.taxonomy.kv.write", version="1.0.0", class_id="document.write")
        write["condition"]["equals"] = "write"
        data["taxonomies"].append(write)
        self.rules = RuleSet.from_dict(data)
        self.bundles[self.rules.digest] = self.rules

    def test_delivery_identity_and_restart(self):
        upload = uid()
        first = self.ingest(baseline_record(), upload)
        self.assertEqual(first["outcome"], "complete")
        self.assertEqual(first["availability"], "released_complete")
        self.restart()
        duplicate = self.ingest(baseline_record(), upload)
        second = self.ingest(baseline_record(), upload, 1)
        third = self.ingest(baseline_record())
        self.assertEqual(first["observation_id"], duplicate["observation_id"])
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(len({first["observation_id"], second["observation_id"], third["observation_id"]}), 3)
        self.assertEqual(len(self.invocations), 3)
        self.assertEqual(self.flow.report(self.scope, SOURCE)["duplicate_deliveries"], 1)
        with self.assertRaisesRegex(FlowError, "delivery_identity_conflict"):
            self.ingest("modified", upload)

    def test_scope_and_pinned_intake_survives_crash(self):
        old = self.rules.digest
        received = self.flow.intake(self.scope, SOURCE, uid(), 0, baseline_record())
        self.assertEqual(received["outcome"], "received")
        self.new_bundle()
        with mock.patch.object(self.flow, "evaluator", side_effect=SimulatedCrash):
            with self.assertRaises(SimulatedCrash):
                self.flow.process(self.scope, received["observation_id"])
        self.restart()
        other_scope = {**self.scope, "tenant_id": uid()}
        with self.assertRaisesRegex(FlowError, "observation_not_found"):
            self.flow.process(other_scope, received["observation_id"])
        complete = self.flow.process(self.scope, received["observation_id"])
        self.assertEqual(complete["outcome"], "complete")
        self.assertEqual(complete["pin"]["bundle_id"], old)
        self.assertEqual(self.ingest(baseline_record())["pin"]["bundle_id"], self.rules.digest)

    def test_worker_pending_initial_scope_limit_pin_and_no_owner_replay(self):
        old = self.rules.digest
        a = self.flow.intake(self.scope, SOURCE, uid(), 0, baseline_record())
        b = self.flow.intake(self.scope, SOURCE, uid(), 0, "bad-frame")
        other_scope = {**self.scope, "tenant_id": uid()}
        foreign = self.flow.intake(other_scope, SOURCE, uid(), 0, baseline_record())
        other = self.flow.intake(self.scope, "synthetic.foreign", uid(), 0, baseline_record())
        prior = self.ingest("unresolved-owner-replay")
        with mock.patch.object(self.flow,"evaluator",side_effect=SimulatedCrash):
            with self.assertRaises(SimulatedCrash):
                self.flow.replay(self.scope,prior["observation_id"],uid())
        self.new_bundle();self.restart()
        for invalid in (0,129,True):
            with self.assertRaises(FlowError):self.flow.process_pending_initial(self.scope,SOURCE,limit=invalid)
        n = len(self.invocations)
        self.assertEqual(self.flow.process_pending_initial(self.scope,SOURCE,limit=1),1)
        first = self.flow.status(self.scope,a["observation_id"])
        self.assertEqual((first["outcome"],first["attempt"],first["pin"]["bundle_id"]),("complete",1,old))
        self.assertEqual(self.flow.status(self.scope,b["observation_id"])["outcome"],"received")
        self.assertEqual(self.flow.process_pending_initial(self.scope,SOURCE,limit=1),1)
        second = self.flow.status(self.scope,b["observation_id"])
        self.assertEqual((second["outcome"],second["attempt"],second["pin"]["bundle_id"]),("unknown_format",1,old))
        self.assertEqual(self.flow.process_pending_initial(self.scope,SOURCE,limit=1),0)
        self.assertEqual(self.invocations[n:],[old,old])
        self.assertEqual(self.flow.status(other_scope,foreign["observation_id"])["outcome"],"received")
        self.assertEqual(self.flow.status(self.scope,other["observation_id"])["outcome"],"received")
        replay=self.flow.status(self.scope,prior["observation_id"])
        self.assertEqual((replay["outcome"],replay["attempt"]),("received",2))
        expired=self.flow.intake(self.scope,SOURCE,uid(),0,baseline_record())
        self.now += self.policy.ttl_seconds
        self.assertEqual(self.flow.process_pending_initial(self.scope,SOURCE,limit=1),0)
        lost=self.flow.status(self.scope,expired["observation_id"])
        self.assertEqual((lost["outcome"],lost["diagnostics"]),("lost",["input.expired"]))

    def test_worker_pending_initial_commits_each_row_before_crash(self):
        a=self.flow.intake(self.scope,SOURCE,uid(),0,baseline_record())
        b=self.flow.intake(self.scope,SOURCE,uid(),0,"bad")
        calls=[]
        def crashing_evaluator(*args):
            calls.append(args[4])
            if len(calls)==2:raise SimulatedCrash
            return self.evaluate(*args)
        with mock.patch.object(self.flow,"evaluator",side_effect=crashing_evaluator):
            with self.assertRaises(SimulatedCrash):
                self.flow.process_pending_initial(self.scope,SOURCE,limit=2)
        self.assertEqual(calls,[a["observation_id"],b["observation_id"]])
        self.restart()
        self.assertEqual(self.flow.status(self.scope,a["observation_id"])["outcome"],"complete")
        self.assertEqual(self.flow.status(self.scope,b["observation_id"])["outcome"],"received")
        self.assertEqual(self.flow.process_pending_initial(self.scope,SOURCE,limit=2),1)
        self.assertEqual(self.flow.status(self.scope,b["observation_id"])["outcome"],"unknown_format")
        self.assertEqual(self.flow.process_pending_initial(self.scope,SOURCE,limit=2),0)

    def test_unknown_invalid_ambiguous_no_partial_output(self):
        unknown = self.ingest("bad")
        invalid = self.ingest(baseline_record(bytes="abc"))
        taxonomy = self.ingest(baseline_record(user=None))
        self.assertEqual([x["outcome"] for x in (unknown, invalid, taxonomy)],
                         ["unknown_format", "normalization_error", "taxonomy_error"])
        with mock.patch.object(self.flow, "evaluator", return_value={
                "outcome": "unknown_format", "matched_parsers": [], "diagnostics": ["parser.no_match"],
                "event": {"partial": True}}):
            bad = self.ingest("fault")
        self.assertEqual(bad["outcome"], "runtime_failure")
        data = self.rules.to_dict()
        parser = deepcopy(data["parsers"][0])
        parser["id"] += ".overlap"
        data["parsers"].append(parser)
        self.rules = RuleSet.from_dict(data)
        self.bundles[self.rules.digest] = self.rules
        ambiguous = self.ingest(baseline_record())
        self.assertEqual(ambiguous["outcome"], "ambiguous_parser")
        self.assertEqual(len(ambiguous["matched_parsers"]), 2)
        output = self.flow.export(self.scope, SOURCE, uid())
        self.assertEqual(output["count"], 0)
        self.assertEqual(load_json((self.root / "out" / output["filename"]).read_bytes()), [])
        with self.assertRaisesRegex(FlowError, "output_selection_not_complete"):
            self.flow.prepare_output(self.scope, SOURCE, uid(), [ambiguous["observation_id"]])

    def test_buffer_count_bytes_ttl_and_research_grouping(self):
        self.policy = FlowPolicy(installation=BufferLimit(4, 12), tenant=BufferLimit(3, 9),
                                 source=BufferLimit(2, 6), ttl_seconds=10)
        self.restart()
        a = self.ingest("bad")
        b = self.ingest("bad")
        signals = self.flow.research_candidates(self.scope, SOURCE)
        self.assertEqual(len(signals), 1)
        self.assertEqual(set(signals[0]["observations"]), {a["observation_id"], b["observation_id"]})
        c = self.ingest("bad")
        status = self.flow.status(self.scope, a["observation_id"])
        self.assertEqual(status["availability"], "evicted")
        self.assertEqual(status["outcome"], "unknown_format")
        report = self.flow.report(self.scope, SOURCE)
        self.assertEqual(report["retained_count"], 2)
        self.assertEqual(report["retained_bytes"], 6)
        self.assertEqual(report["unavailable_input_intervals"]["evicted"]["count"], 1)
        self.now += 10
        self.flow.expire()
        report = self.flow.report(self.scope, SOURCE)
        self.assertEqual(report["retained_bytes"], 0)
        self.assertEqual(report["availability"]["expired"], 2)
        self.assertEqual(self.flow.research_candidates(self.scope, SOURCE), [])
        with self.assertRaisesRegex(FlowError, "replay_input_unavailable"):
            self.flow.replay(self.scope, c["observation_id"], uid())

    def test_pending_loss_and_backpressure_explicit(self):
        self.policy = FlowPolicy(source=BufferLimit(1, 10), overflow="backpressure", ttl_seconds=5)
        self.restart()
        upload = uid()
        first = self.flow.intake(self.scope, SOURCE, upload, 0, "bad")
        refused = self.flow.intake(self.scope, SOURCE, upload, 1, "bad")
        self.assertFalse(refused["ack"])
        self.assertNotIn("observation_id", refused)
        self.now += 5
        retry = self.ingest("bad", upload, 1)
        self.assertTrue(retry["ack"])
        self.assertEqual(self.flow.status(self.scope, first["observation_id"])["outcome"], "lost")
        self.assertEqual(self.flow.history(self.scope, first["observation_id"])[0]["outcome"], "lost")

    def test_installation_and_tenant_limits(self):
        self.policy = FlowPolicy(installation=BufferLimit(2, 6), tenant=BufferLimit(1, 3),
                                 source=BufferLimit(2, 6))
        self.restart()
        first = self.ingest("one", source="a")
        self.ingest("two", source="b")
        self.assertEqual(self.flow.status(self.scope, first["observation_id"])["availability"], "evicted")
        second_scope = {**self.scope, "tenant_id": uid()}
        second = self.ingest("bad", scope=second_scope)
        third_scope = {**self.scope, "tenant_id": uid()}
        self.ingest("bad", scope=third_scope)
        self.assertEqual(self.flow.report(self.scope, "b")["retained_count"], 0)
        self.assertEqual(self.flow.status(second_scope, second["observation_id"])["availability"], "retained")

    def test_replay_same_observation_with_durable_pin(self):
        old = self.ingest(baseline_record(op="write"))
        oid, operation = old["observation_id"], uid()
        self.assertEqual(old["outcome"], "normalization_error")
        self.new_bundle()
        new_pin = self.rules.digest
        with mock.patch.object(self.flow, "evaluator", side_effect=SimulatedCrash):
            with self.assertRaises(SimulatedCrash):
                self.flow.replay(self.scope, oid, operation)
        self.restart()
        result = self.flow.replay(self.scope, oid, operation)
        self.assertEqual((result["observation_id"], result["attempt"], result["outcome"]), (oid, 2, "complete"))
        self.assertEqual(result["pin"]["bundle_id"], new_pin)
        again = self.flow.replay(self.scope, oid, operation)
        self.assertEqual(again["attempt"], 2)
        self.assertEqual(len(self.flow.history(self.scope, oid)), 2)
        self.assertEqual(self.flow.report(self.scope, SOURCE)["accepted"], 1)

    def test_reinterpretation_new_version_and_frozen_file(self):
        raw = baseline_record()
        old = self.ingest(raw)
        oid, old_op = old["observation_id"], uid()
        prior = self.flow.export(self.scope, SOURCE, old_op)
        oldfile = self.root / "out" / prior["filename"]
        oldbytes = oldfile.read_bytes()
        self.new_bundle()
        with self.assertRaisesRegex(FlowError, "replay_input_unavailable"):
            self.flow.replay(self.scope, oid, uid())
        updated = self.flow.replay(self.scope, oid, uid(), raw=raw)
        self.assertEqual(updated["attempt"], 2)
        newer = self.flow.export(self.scope, SOURCE, uid())
        self.assertEqual(newer["count"], 1)
        self.assertNotEqual(prior["digest"], newer["digest"])
        self.assertEqual(load_json((self.root / "out" / newer["filename"]).read_bytes())[0]["previous_interpretation_revision"], 1)
        self.assertEqual(oldfile.read_bytes(), oldbytes)
        self.assertEqual(self.flow.export(self.scope, SOURCE, old_op)["digest"], prior["digest"])
        self.assertEqual(self.flow.report(self.scope, SOURCE)["current_interpretations"], 1)
        self.assertEqual(self.flow.report(self.scope, SOURCE)["confirmed_current"], 1)

    def test_output_recovery_after_crash_and_conflict(self):
        self.ingest(baseline_record())
        op = uid()
        m = self.flow.prepare_output(self.scope, SOURCE, op)
        original = self.flow._publish_bytes

        def after_effect(*args):
            original(*args)
            raise SimulatedCrash()

        with mock.patch.object(self.flow, "_publish_bytes", side_effect=after_effect):
            with self.assertRaises(SimulatedCrash):
                self.flow.publish_output(self.scope, SOURCE, op)
        path = self.root / "out" / m["filename"]
        self.assertTrue(path.is_file())
        self.restart()
        self.assertEqual(self.flow.prepare_output(self.scope, SOURCE, op)["status"], "pending")
        recovered = self.flow.publish_output(self.scope, SOURCE, op)
        self.assertEqual(recovered["status"], "confirmed")
        self.assertEqual(recovered["digest"], m["digest"])
        self.assertEqual(len(list((self.root / "out").glob("*.json"))), 1)
        op2 = uid()
        m2 = self.flow.prepare_output(self.scope, SOURCE, op2)
        p2 = self.root / "out" / m2["filename"]
        p2.write_bytes(b"conflict")
        self.assertEqual(self.flow.publish_output(self.scope, SOURCE, op2)["status"], "failed")
        self.assertEqual(p2.read_bytes(), b"conflict")
        with self.assertRaisesRegex(FlowError, "output_operation_conflict"):
            self.flow.prepare_output(self.scope, SOURCE, op, [])

    def test_output_failure_before_effect_and_bounded_batch(self):
        self.policy = FlowPolicy(max_batch=1)
        self.restart()
        a = self.ingest(baseline_record())
        self.ingest(baseline_record())
        with self.assertRaisesRegex(FlowError, "explicit_bounded_batch_required"):
            self.flow.prepare_output(self.scope, SOURCE, uid())
        op = uid()
        m = self.flow.prepare_output(self.scope, SOURCE, op, [a["observation_id"]])
        with mock.patch("ares_core.runtime_flow.os.link", side_effect=OSError):
            self.assertEqual(self.flow.publish_output(self.scope, SOURCE, op)["status"], "failed")
        self.assertFalse((self.root / "out" / m["filename"]).exists())
        self.assertEqual(list((self.root / "out").glob("*.tmp")), [])
        self.assertEqual(self.flow.publish_output(self.scope, SOURCE, op)["status"], "confirmed")

    def test_size_and_runtime_failures_no_false_retention(self):
        self.policy = FlowPolicy(max_input_bytes=10, source=BufferLimit(2, 4))
        self.restart()
        self.assertEqual(self.ingest("12345678901")["outcome"], "invalid")
        overflow = self.ingest("12345")
        self.assertEqual((overflow["outcome"], overflow["availability"]), ("lost", "rejected_size"))
        with mock.patch.object(self.flow, "evaluator", side_effect=RuntimeError):
            fail = self.ingest("bad")
        self.assertEqual((fail["outcome"], fail["availability"]), ("runtime_failure", "retained"))
        self.assertEqual(self.flow.report(self.scope, SOURCE)["retained_bytes"], 3)

    def test_file_framing_size_digest_and_duplicate(self):
        self.policy = FlowPolicy(max_input_bytes=128)
        self.restart()
        path = self.root / "source.log"
        path.write_bytes(baseline_record().encode() + b"\n" + b"X" * 3000 + b"\n\xffbad\nunknown")
        upload = uid()
        rows = list(self.flow.ingest_file(self.scope, SOURCE, upload, path))
        self.assertEqual([x["outcome"] for x in rows], ["complete", "invalid", "invalid", "unknown_format"])
        self.assertEqual(rows[1]["diagnostics"], ["input.size_limit"])
        self.assertEqual(rows[2]["diagnostics"], ["input.encoding"])
        self.assertEqual([x["position"] for x in rows], list(range(4)))
        duplicate = list(self.flow.ingest_file(self.scope, SOURCE, upload, path))
        self.assertTrue(all(x["duplicate"] for x in duplicate))
        self.assertEqual([x["observation_id"] for x in duplicate], [x["observation_id"] for x in rows])
        path.write_bytes(baseline_record().encode() + b"\n" + b"X" * 2999 + b"Z\n")
        with self.assertRaisesRegex(FlowError, "delivery_identity_conflict"):
            list(self.flow.ingest_file(self.scope, SOURCE, upload, path))

    def test_thousand_unknown_are_distinct_under_bounded_group(self):
        self.policy = FlowPolicy(source=BufferLimit(10, 30))
        self.restart()
        upload = uid()
        observations = [self.ingest("bad", upload, pos)["observation_id"] for pos in range(1000)]
        report = self.flow.report(self.scope, SOURCE)
        self.assertEqual(len(set(observations)), 1000)
        self.assertEqual(report["accepted"], 1000)
        self.assertEqual(report["outcomes"], {"unknown_format": 1000})
        self.assertEqual(report["retained_count"], 10)
        self.assertEqual(report["availability"]["evicted"], 990)
        candidates = self.flow.research_candidates(self.scope, SOURCE)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(len(candidates[0]["observations"]), 10)

    def test_output_intent_is_bound_to_destination(self):
        self.ingest(baseline_record())
        op = uid()
        self.flow.prepare_output(self.scope, SOURCE, op)
        with RuntimeFlow(self.root / "flow.db", self.root / "other-output", self.pin, self.evaluator) as changed:
            with self.assertRaisesRegex(FlowError, "output_destination_mismatch"):
                changed.publish_output(self.scope, SOURCE, op)
            self.assertEqual(list((self.root / "other-output").iterdir()), [])
        self.assertEqual(self.flow.publish_output(self.scope, SOURCE, op)["status"], "confirmed")
