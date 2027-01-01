"""Offline analysis of actual /3 projection and accounting fallback."""
import copy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from ares_core import research_trace as rt
from ares_core.contracts import canonical_json
from ares_core.control_capacity import MAX_CHECKPOINT_BYTES
from ares_core.experiment_admission import CONFIRMED_CHAT_PLAN, ExperimentAdmission
from ares_core.trace_metrics import TraceMetricsError, analyze_traces, read_public_trace, validate_public_trace
from test_trace_metrics import complete, owner_evidence_complete, turn, uid


def experiment(policy="owner-evidence"):
    return ExperimentAdmission(CONFIRMED_CHAT_PLAN,360,110000,16384,3600,900,0,policy,120,240).report()


def scalable(trace, policy="owner-evidence"):
    raw=copy.deepcopy(trace)
    raw["run"].update(acceptance_policy=policy,experiment=experiment(policy))
    return rt.public_projection(raw)


def fallback(directory, state="unknown"):
    # Exercise the actual fallback exporter, not a guessed reduced shape.
    trace=rt.ResearchTrace(Path(directory),synthetic_authorized=True)
    tid=uid()
    return trace.accounting_snapshot({
        "status":"stopped", "acceptance_policy":"k07-regression",
        "experiment":experiment("k07-regression"),
        "reason":"accounting.reconciliation_required" if state=="unknown" else "trace.capacity_exceeded",
        "http_attempts":2,
        "tasks":[{"domain":"parser","task_id":tid,"state":"SUCCEEDED","model_calls":2,"tool_calls":1}],
        "accounting":{"currency":"USD","status":"unresolved" if state=="unknown" else "confirmed",
                     "unsettled_calls":int(state=="unknown"),"known_settled_subtotal":"0.1",
                     "calls":[{"task_id":tid,"call_id":uid(),"state":"settled",
                               "actual_input_tokens":30,"actual_output_tokens":9,"reserved_input_tokens":70},
                              {"task_id":tid,"call_id":uid(),"state":state,
                               "reserved_input_tokens":40,"actual_input_tokens":9999,
                               "actual_output_tokens":10}]}})


class ScalableMetrics(TestCase):
    def test_exact_360_turn_trace_and_cli_file_with_new_task_tool_bound(self):
        tasks=[]
        for d in rt.DOMAINS:
            rows=[turn(d,"report_feedback",action="report_feedback",
                       summary={"reported":True},args={"category":"validation"}) for _ in range(120)]
            tasks.append({"domain":d,"task_id":uid(),"state":"WAIT_RESOURCE","model_calls":120,
                          "tool_calls":240,"turns":rows})
        t=rt.public_projection({"run":{"acceptance_policy":"owner-evidence","experiment":experiment(),
            "status":"stopped","http_attempts":360,"reason":"resource.quota_exhausted",
            "accounting":{"status":"confirmed","unsettled_calls":0}},"tasks":tasks})
        self.assertEqual(t["version"],rt.SCALABLE_VERSION)
        self.assertEqual(validate_public_trace(t),t)
        m=analyze_traces([t,t])
        r,=m["runs"]
        self.assertEqual(r["metrics"]["tokens"]["input"]["confirmed_total"],360*40)
        self.assertEqual(r["metrics"]["feedback"]["reports_or_gap_actions_selected"],360)
        self.assertEqual(r["metrics"]["action_evidence"]["status"],"projected")
        self.assertEqual(r["http_attempts_reported"],360)
        self.assertEqual([t["checkpoint_tool_calls"] for t in r["tasks"]],[240]*3)
        self.assertEqual(m["documents"]["exact_duplicates_ignored"],1)
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/rt.PUBLIC_FILE;p.write_bytes(canonical_json(t))
            self.assertEqual(read_public_trace(p),t)
        bad=copy.deepcopy(t);bad["tasks"][0]["turns"].append(turn("parser","probe"))
        with self.assertRaises(TraceMetricsError):
            validate_public_trace(bad)
        bad=copy.deepcopy(t);bad["tasks"][0]["tool_calls"]=241
        with self.assertRaises(TraceMetricsError):
            validate_public_trace(bad)

    def test_large_public_artifact_over_historical_v2_bytes(self):
        from test_trace_capacity import projected_worst_turn
        t=rt.public_projection({"run":{"acceptance_policy":"owner-evidence","experiment":experiment(),
                                        "status":"stopped","http_attempts":360},
            "tasks":[{"domain":d,"task_id":uid(),"state":"WAIT_RESOURCE","model_calls":120,
                      "tool_calls":240,"turns":[projected_worst_turn(d) for _ in range(120)]}
                     for d in rt.DOMAINS]})
        self.assertGreater(len(canonical_json(t)),rt.V2_MAX_PUBLIC)
        with TemporaryDirectory() as tmp:
            p=Path(tmp)/rt.PUBLIC_FILE;p.write_bytes(canonical_json(t))
            self.assertEqual(read_public_trace(p),t)
        m=analyze_traces([t])
        self.assertEqual(m["aggregate"]["turn_rows_observed"],360)
        self.assertEqual(m["aggregate"]["tokens"]["input"]["known_settled_subtotal"],str(360*((1<<53)-1)))
        self.assertIsNone(m["aggregate"]["tokens"]["input"]["confirmed_total"])

    def test_checkpoint_capacity_is_not_abstention_or_trace_loss(self):
        row=turn("parser",action="defer",receipt="not_applicable")
        t=rt.public_projection({"run":{"acceptance_policy":"owner-evidence","experiment":experiment(),
            "status":"stopped","http_attempts":1,"reason":"research.checkpoint_capacity",
            "accounting":{"status":"confirmed","unsettled_calls":0}},
            "tasks":[{"domain":"parser","task_id":uid(),"state":"WAIT_RESOURCE","model_calls":1,
                      "tool_calls":0,"turns":[row],
                      "capacity_stop":{"kind":"checkpoint_bytes","planned_bytes":MAX_CHECKPOINT_BYTES-10,
                                       "reserved_growth_bytes":512,"limit_bytes":MAX_CHECKPOINT_BYTES}}]})
        r,=analyze_traces([t])["runs"]
        self.assertEqual(r["observed_completion"],"checkpoint_capacity_stop")
        self.assertEqual(r["checkpoint_capacity_stops"],1)
        self.assertEqual(r["tasks"][0]["capacity_stop"],t["tasks"][0]["capacity_stop"])
        self.assertEqual(r["metrics"]["feedback"]["explicit_model_defers"],1)
        self.assertEqual(r["metrics"]["tokens"]["input"]["confirmed_total"],40)
        self.assertEqual(r["metrics"]["action_evidence"]["status"],"projected")
        # Even a fully witnessed claimed success cannot hide a capacity stop.
        disputed=scalable(owner_evidence_complete())
        disputed["tasks"][0]["capacity_stop"]=t["tasks"][0]["capacity_stop"]
        disputed=rt.public_projection(disputed)
        self.assertEqual(analyze_traces([disputed])["runs"][0]["observed_completion"],
                         "terminal_claim_missing_evidence")

    def test_accounting_fallback_is_not_zero_behavior_or_verified_completion(self):
        with TemporaryDirectory() as tmp:
            t=fallback(tmp)
            self.assertEqual(read_public_trace(Path(tmp)/rt.PUBLIC_FILE),t)
        m=analyze_traces([t])
        r,=m["runs"]
        self.assertEqual(r["observed_completion"],"trace_evidence_omitted")
        self.assertEqual(r["trace_status"],"trace.capacity_exceeded")
        self.assertEqual(r["accounting"]["status"],"unresolved")
        for stats in (r["metrics"],r["tasks"][0]["metrics"],m["domains"]["parser"]["metrics"],m["aggregate"]):
            self.assertEqual(stats["call_states"],{"settled":1,"unknown":1})
            self.assertEqual(stats["tokens"]["input"]["known_settled_subtotal"],30)
            self.assertEqual(stats["tokens"]["input"]["known_outstanding_reservation_subtotal"],40)
            self.assertIsNone(stats["tokens"]["input"]["confirmed_total"])
            self.assertEqual(stats["action_evidence"]["status"],"omitted")
            for name in ("decision_actions","selected_tools","tool_receipts","receipt_confirmed_tool_effects",
                         "validation","feedback","repair","provider_attempt_latency_ms"):
                self.assertIsNone(stats[name])
        task=r["tasks"][0]
        self.assertIsNone(task["research_protocol_false_acceptance"])
        self.assertIsNone(task["phase_missing_at_finish"])
        self.assertIsNone(task["finish_rejections"])
        self.assertIsNone(task["calls"][1]["actual_input_tokens"])
        self.assertIsNone(task["calls"][0]["action"])
        self.assertEqual(m["domains"]["parser"]["research_protocol_not_applicable_count"],0)
        self.assertEqual(m["by_acceptance_policy"]["k07-regression"]["reference_regression_evidence_unknown_count"],1)
        self.assertEqual(m["by_acceptance_policy"]["k07-regression"]["action_evidence_omitted_runs"],1)

    def test_mixed_omission_and_observation_are_separate(self):
        with TemporaryDirectory() as tmp:
            t=fallback(tmp,state="settled")
        old=complete(); modern=scalable(owner_evidence_complete())
        m=analyze_traces([t,old,modern])
        self.assertEqual(m["source_trace_versions"],[rt.VERSION,rt.SCALABLE_VERSION])
        self.assertEqual(m["aggregate"]["action_evidence"]["status"],"partial")
        self.assertEqual(m["aggregate"]["action_evidence"]["tasks_excluded"],1)
        self.assertEqual(m["aggregate"]["action_evidence"]["turn_rows_excluded"],2)
        self.assertNotIn("missing",m["aggregate"]["decision_actions"])
        self.assertIsNone(m["aggregate"]["tokens"]["input"]["confirmed_total"])
        self.assertEqual(m["outcomes"]["observed_completion_counts"],
                         {"trace_evidence_omitted":1,"verified_synthetic_complete":2})
        # Even a marker attached to an otherwise complete chronology excludes
        # suspect actions, not only rows with decision={}.
        modern["tasks"][0]["trace_status"]="trace.capacity_exceeded"
        modern=rt.public_projection(modern)
        r,=analyze_traces([modern])["runs"]
        self.assertEqual(r["observed_completion"],"trace_evidence_omitted")
        self.assertEqual(r["metrics"]["action_evidence"]["status"],"partial")
        self.assertIsNone(r["tasks"][0]["metrics"]["selected_tools"])
        self.assertIsNone(r["tasks"][0]["calls"][0]["action"])
        disputed=scalable(owner_evidence_complete())
        disputed["run"]["trace_status"]="trace.capacity_exceeded"
        disputed=rt.public_projection(disputed)
        r,=analyze_traces([disputed])["runs"]
        self.assertEqual(r["observed_completion"],"trace_evidence_omitted")
        self.assertIsNone(r["metrics"]["feedback"])
        # A capacity stop reason alone must not rescue a contradictory success.
        disputed["run"].pop("trace_status")
        disputed["run"]["reason"]="trace.capacity_exceeded"
        disputed=rt.public_projection(disputed)
        r,=analyze_traces([disputed])["runs"]
        self.assertEqual(r["observed_completion"],"trace_evidence_omitted")
        self.assertIsNone(r["metrics"]["tokens"]["input"]["confirmed_total"])

    def test_missing_task_rows_do_not_become_zero_action_run(self):
        t=rt.public_projection({"run":{"acceptance_policy":"owner-evidence","experiment":experiment(),
                                      "status":"stopped","trace_status":"trace.capacity_exceeded"},"tasks":[]})
        m=analyze_traces([t])
        self.assertIsNone(m["runs"][0]["metrics"]["feedback"])
        self.assertIsNone(m["aggregate"]["decision_actions"])
        self.assertEqual(m["aggregate"]["action_evidence"]["runs_with_no_projected_task_rows_and_omission"],1)
        m=analyze_traces([t,complete()])
        self.assertEqual(m["aggregate"]["action_evidence"]["status"],"partial")
        self.assertEqual(m["aggregate"]["action_evidence"]["runs_with_no_projected_task_rows_and_omission"],1)

    def test_historical_versions_reject_scalable_fields_and_no_study_inputs(self):
        for old in (complete(),owner_evidence_complete()):
            bad=copy.deepcopy(old);bad["tasks"][0]["reason"]="research.checkpoint_capacity"
            with self.assertRaises(TraceMetricsError):
                validate_public_trace(bad)
            bad=copy.deepcopy(old);bad["tasks"][0]["turns"][0]["decision"]["args"]["code"]="trace.capacity_exceeded"
            with self.assertRaises(TraceMetricsError):
                validate_public_trace(bad)
        v2=owner_evidence_complete()
        for key,val in (("trace_status","trace.unavailable"),):
            bad=copy.deepcopy(v2);bad["run"][key]=val
            with self.assertRaises(TraceMetricsError):
                validate_public_trace(bad)
        bad=copy.deepcopy(v2);bad["run"]["experiment"]["representation"]["domain_model_decisions"]=120
        with self.assertRaises(TraceMetricsError):
            validate_public_trace(bad)
        bad=copy.deepcopy(v2);bad["run"]["experiment"]["run"]["task_tool_calls"]=64
        with self.assertRaises(TraceMetricsError):
            validate_public_trace(bad)
        good=scalable(v2)
        self.assertEqual(validate_public_trace(good),good)
        for bad in ({**good,"profile":"parser.routed_layout"},{**good,"version":"ares.synthetic.study.trace/1"},
                    {**good,"protected":{"raw":"SECRET"}}):
            with self.assertRaises(TraceMetricsError) as e:
                validate_public_trace(bad)
            self.assertNotIn("SECRET",str(e.exception))
