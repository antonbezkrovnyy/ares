"""Offline metrics over exact v1 public projections, with synthetic data only."""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from ares_core.contracts import canonical_json, content_digest, load_json
from ares_core.research_trace import DOMAINS, public_projection
from ares_core.trace_metrics import (TraceMetricsError, analyze_traces, read_public_trace,
                                     validate_public_trace)


def uid():
    return str(uuid4())


def digest(i):
    return f"{i:064x}"


def turn(owner, name=None, *, action="tool", summary=None, args=None, state="settled",
         receipt="success", latency=11, actual_in=40, actual_out=7):
    t = {"call_id":uid(), "step_id":uid(), "state":state,
         "decision":{"action":action}, "receipt":receipt, "provider_ms":latency,
         "reserved_input_tokens":100, "reserved_output_tokens":20,
         "estimated_max_cost":{"currency":"RUB","amount":"0"}}
    if actual_in is not None:
        t["actual_input_tokens"]=actual_in
    if actual_out is not None:
        t["actual_output_tokens"]=actual_out
    if state=="settled":
        t["actual_cost"]={"currency":"RUB","amount":"0"}
        t["decision_digest"]=digest(1)
    if name:
        t["decision"].update(tool_id=owner+"."+name,args=args or {})
        t.update(tool_digest=digest(2),args_digest=digest(3),operation_id=uid(),invocation_id=uid())
        if receipt=="success":
            t["result_digest"]=digest(4)
            t["summary"]=summary or {}
            if name in {"draft","repair","stage","report_feedback"}:
                t["effect_digest"]=digest(5)
    elif action=="finish":
        t["decision"]["slot"]=0
    elif action=="defer":
        t["decision"]["reason"]="missing_dependency"
    return t


def research_task(owner, repair=False):
    slot={"slot":0}
    def t(tool, summary, args=None, action="tool"):
        return turn(owner,tool,action=action,summary=summary,args=args)
    if owner=="parser":
        rows=[
            t("search",{"slots":[0]}),t("read",{"codec":"json-object"},slot),
            t("probe",{"fields":5},{"sample":0}),
            t("run",{"outcome":"unknown_format"},{"target":"catalog","slot":0,"sample":0}),
            t("draft",{"slot":0},slot,action="propose"),
            t("run",{"outcome":"unique_match"},{"target":"draft","slot":0,"sample":0}),
            t("evaluate",{"passed":True,"positive":True,"negative":True,"boundary":True},
              {"target":"draft","slot":0}),
        ]
        phases=("search","read","probe","compare_catalog","propose","preview","test")
    else:
        rows=[
            t("search",{"count":1},{"kind":"dictionary"}),
            t("catalog",{"entries":2}),t("inspect",{"observations":2}),
            t("draft",{"drafted":True},slot,action="propose"),
            t("preview",{"compatible":True,"accepted":2},slot),
            t("test",{"passed":True,"positive":True,"negative":True,"boundary":True},slot),
            t("stage",{"staged":True},slot)
        ]
        phases=("search","catalog","inspect","propose","preview","test","stage")
    steps={p:r["step_id"] for p,r in zip(phases,rows)}
    # Insert a failed separate hypothesis/feedback/repair journey without
    # changing the independently witnessed successful selected slot.
    if repair:
        insert=t("evaluate",{"passed":False,"positive":True,"negative":False,"boundary":True},
                 {"target":"draft","slot":1})
        insert["mismatches"]=["captures"]
        report=t("report_feedback",{"reported":True,"status":"open"},
                 {"category":"validation","problem":"controls_failed","remedy":"review_rule"},
                 action="report_feedback")
        fix=t("repair",{"repaired":True},{"slot":2,"base":1},action="propose")
        rows[4:4]=[insert,report,fix]
    finish=turn(owner,action="finish",receipt="not_applicable")
    rows.append(finish)
    return {"domain":owner,"task_id":uid(),"state":"SUCCEEDED","model_calls":len(rows),
            "tool_calls":len(rows)-1,"turns":rows,
            "witness":{"slot":0,"verified_steps":steps,"finish_step":finish["step_id"]}}


def complete():
    tasks=[research_task(d, repair=d=="parser") for d in DOMAINS]
    return public_projection({"run":{
        "status":"verified_replay_and_reuse",
        "http_attempts":sum(len(t["turns"]) for t in tasks),
        "activation_policy":"activate-synthetic-if-passed","activated":True,"admitted":True,
        "published_domains":list(DOMAINS),
        "accounting":{"status":"confirmed","unsettled_calls":0,"confirmed_cost":"0","currency":"RUB"},
        "gate":{"passed":True,"engine":"rust","checks":10},
        "replay":{"outcome":"complete","attempt":2,"same_observation":True},
        "reuse":{"outcome":"complete","additional_model_calls":0,"additional_tasks":0,
                 "fresh_runtime_process":True}
    },"tasks":tasks})


def unresolved():
    a=turn("parser","search",summary={"slots":[0]},actual_in=55,actual_out=13)
    b=turn("parser",state="unknown",receipt="pending",actual_in=9999,actual_out=None)
    c={"call_id":uid(),"step_id":uid(),"state":"intent","receipt":"pending"}
    return public_projection({"run":{"status":"stopped","http_attempts":2,"activated":False,
        "reason":"effect.unknown","accounting":{"status":"unresolved","unsettled_calls":1,
        "known_settled_subtotal":"0","outstanding_reserved_cost":"0","currency":"RUB"}},
        "tasks":[{"domain":"parser","task_id":uid(),"state":"WAIT_RETRY","model_calls":3,"tool_calls":1,
                  "turns":[a,b,c]}]})


def owner_evidence_complete():
    tasks=[]
    for owner in DOMAINS:
        read = turn(owner, "probe" if owner == "parser" else "inspect",
                    summary={"fields":5} if owner=="parser" else {"observations":2})
        draft = turn(owner,"draft",action="propose",args={"slot":0},summary={"drafted":True})
        stage = turn(owner,"stage",args={"slot":0},summary={"staged":True})
        finish = turn(owner,action="finish",receipt="not_applicable")
        rows=[read,draft,finish] if owner=="parser" else [read,draft,stage,finish]
        tasks.append({"domain":owner,"task_id":uid(),"state":"SUCCEEDED","model_calls":len(rows),
                      "tool_calls":len(rows)-1,"turns":rows,
                      "witness":{"slot":0,"finish_step":finish["step_id"],"owner_validation":True,
                                 "verified_steps":{"source_evidence":read["step_id"],"proposal":draft["step_id"]}}})
    return public_projection({"run":{
        "acceptance_policy":"owner-evidence","status":"verified_replay_and_reuse",
        "experiment":{"provider_plan":{"max_concurrent":12,"requests_per_minute":120,
                                        "context_tokens":138000,"max_completion_tokens":16384},
                      "run":{"max_calls":48,"io_timeout_ms":45000},"representation":{"trace_calls":192}},
        "case_elapsed_ms":1800,"http_attempts":sum(len(t["turns"]) for t in tasks),
        "activation_policy":"activate-synthetic-if-passed","activated":True,"admitted":True,
        "gate":{"passed":True,"engine":"rust","checks":10},
        "replay":{"outcome":"complete","attempt":2,"same_observation":True},
        "reuse":{"outcome":"complete","additional_model_calls":0,"additional_tasks":0,
                 "fresh_runtime_process":True},
        "accounting":{"status":"confirmed","unsettled_calls":0,"confirmed_cost":"0","currency":"RUB"}
    },"tasks":tasks})


class TraceMetrics(unittest.TestCase):
    def test_exact_version_shapes_and_complete_synthetic_run(self):
        trace=complete()
        self.assertEqual(validate_public_trace(trace),trace)
        m=analyze_traces([trace])
        run,=m["runs"]
        self.assertEqual(run["trace_digest"],content_digest(trace))
        self.assertEqual(run["observed_completion"],"verified_synthetic_complete")
        self.assertEqual(run["metrics"]["call_states"],{"settled":27})
        self.assertEqual(run["metrics"]["tokens"]["input"]["confirmed_total"],27*40)
        self.assertEqual(run["metrics"]["tokens"]["output"]["confirmed_total"],27*7)
        self.assertEqual(run["metrics"]["provider_attempt_latency_ms"]["n"],27)
        p=m["domains"]["parser"]
        self.assertEqual(p["metrics"]["validation"]["owner_tests"],{"passed":1,"failed":1,"unverified":0})
        self.assertEqual(p["metrics"]["feedback"]["reports_or_gap_actions_selected"],1)
        self.assertEqual(p["metrics"]["repair"]["proposals_selected"],1)
        self.assertEqual(p["metrics"]["repair"]["draft_receipts_success"],1)
        self.assertEqual(p["metrics"]["validation"]["failure_diagnostic_codes"],{"captures":1})
        self.assertEqual(p["metrics"]["receipt_confirmed_tools"]["parser.search"],1)
        self.assertEqual(p["per_accounted_task"]["input_tokens_per_accounted_unit"]["n"],1)
        self.assertIsNone(m["per_accounted_run"]["input_tokens_per_accounted_unit"]["p95_nearest_rank"])
        self.assertNotIn("route_price",json.dumps(m))
        self.assertIn("not_measured",m["outcomes"]["semantic_correctness"])
        self.assertTrue(canonical_json(m))

    def test_unknown_and_intent_never_count_as_zero_or_confirmed(self):
        t=unresolved(); m=analyze_traces([t])
        run,=m["runs"]
        tokens=run["metrics"]["tokens"]
        self.assertEqual(run["metrics"]["call_states"],{"intent":1,"settled":1,"unknown":1})
        self.assertEqual(tokens["input"]["known_settled_subtotal"],55)
        self.assertIsNone(tokens["input"]["confirmed_total"])
        self.assertEqual(tokens["input"]["known_outstanding_reservation_subtotal"],100)
        self.assertEqual(tokens["input"]["open_rows_missing_reservation"],1)
        self.assertEqual(tokens["open_or_unknown_call_rows"],2)
        self.assertEqual(tokens["nonsettled_rows_claiming_actual_usage"],1)
        self.assertEqual(tokens["input"]["observed_settled_per_call"]["n"],1)
        calls=run["tasks"][0]["calls"]
        self.assertIsNone(calls[1]["actual_input_tokens"])
        self.assertIsNone(calls[2]["reserved_input_tokens"])
        self.assertEqual(m["per_accounted_run"]["input_tokens_per_accounted_unit"]["n"],0)
        self.assertIsNone(m["aggregate"]["tokens"]["output"]["confirmed_total"])
        self.assertEqual(m["domains"]["taxonomy"]["tasks_observed"],0)
        self.assertIsNone(m["domains"]["taxonomy"]["metrics"]["tokens"]["input"]["confirmed_total"])

    def test_duplicate_and_overlapping_snapshots_fail_closed(self):
        t=complete()
        m=analyze_traces([t,copy.deepcopy(t)])
        self.assertEqual(m["documents"]["unique_public_snapshots"],1)
        self.assertEqual(m["documents"]["exact_duplicates_ignored"],1)
        u=copy.deepcopy(t);u["run"]["status"]="stopped"
        with self.assertRaisesRegex(TraceMetricsError,"metrics.overlapping_tasks"):
            analyze_traces([t,public_projection(u)])
        v=complete()
        v["tasks"][0]["turns"][0]["call_id"]=t["tasks"][0]["turns"][0]["call_id"]
        with self.assertRaisesRegex(TraceMetricsError,"metrics.overlapping_calls"):
            analyze_traces([t,public_projection(v)])
        a=unresolved();a["tasks"][0]["turns"][1]["call_id"]=a["tasks"][0]["turns"][0]["call_id"]
        with self.assertRaisesRegex(TraceMetricsError,"metrics.overlapping_calls"):
            analyze_traces([public_projection(a)])

    def test_wrong_version_owner_envelope_and_extra_fields_rejected_not_stripped(self):
        t=complete()
        bad=copy.deepcopy(t)
        bad["tasks"][0]["turns"][0]["decision"]["rule"]={"SECRET":"SHOULD_NOT_BE_ACCEPTED"}
        for value in (bad,{**t,"version":"private-envelope/1"}, {**t,"profile":"other"},
                      {"ciphertext":"secret"}, {**t,"protected":{"private":"secret"}}):
            with self.assertRaises(TraceMetricsError) as ex:
                analyze_traces([value])
            self.assertNotIn("SECRET",str(ex.exception))
            self.assertNotIn("secret",str(ex.exception))

    def test_count_coverage_and_terminal_claim_do_not_infer_missing_records(self):
        t=complete();t["run"]["http_attempts"]=28
        m=analyze_traces([public_projection(t)])
        self.assertIsNone(m["runs"][0]["metrics"]["tokens"]["input"]["confirmed_total"])
        partial=public_projection({"run":{"status":"running","http_attempts":0},"tasks":[]})
        m=analyze_traces([partial])
        self.assertEqual(m["runs"][0]["observed_completion"],"incomplete_snapshot")
        self.assertIsNone(m["runs"][0]["metrics"]["tokens"]["input"]["confirmed_total"])
        fabricated=public_projection({"run":{"status":"verified_replay_and_reuse","activated":True},"tasks":[]})
        self.assertEqual(analyze_traces([fabricated])["runs"][0]["observed_completion"],
                         "terminal_claim_missing_evidence")

    def test_mixed_distinct_runs_have_observed_distributions_and_unknown_totals(self):
        a,b,c=complete(),complete(),unresolved()
        b["tasks"][0]["turns"][0]["actual_input_tokens"]=123
        b=public_projection(b)
        m=analyze_traces([a,b,c])
        d=m["per_accounted_run"]["input_tokens_per_accounted_unit"]
        self.assertEqual((d["n"],d["min"],d["max"],d["p95_nearest_rank"]),(2,1080,1163,1163))
        self.assertIsNone(m["aggregate"]["tokens"]["input"]["confirmed_total"])
        self.assertEqual(m["aggregate"]["tokens"]["input"]["known_settled_subtotal"],1080+1163+55)
        self.assertEqual(m["outcomes"]["observed_completion_counts"]["verified_synthetic_complete"],2)

    def test_v2_owner_mode_does_not_infer_false_acceptance_from_reference_phases(self):
        t = owner_evidence_complete()
        self.assertEqual(t["version"],"ares.synthetic.research.trace/2")
        m = analyze_traces([t])
        run,=m["runs"]
        self.assertEqual(run["observed_completion"],"verified_synthetic_complete")
        self.assertEqual(run["observed_case_elapsed_ms"],1800)
        self.assertEqual(run["declared_experiment"]["provider_plan"]["max_concurrent"],12)
        for task in run["tasks"]:
            self.assertIsNone(task["research_protocol_false_acceptance"])
            self.assertIsNone(task["phase_missing_at_finish"])
            self.assertTrue(task["reference_regression_missing_at_finish"])
        policy=m["by_acceptance_policy"]["owner-evidence"]
        self.assertEqual(policy["reference_regression_not_applicable_count"],3)
        self.assertEqual(policy["reference_regression_false_acceptance_count"],0)
        self.assertEqual(policy["observed_case_elapsed_ms"]["n"],1)
        # The owner-only method is not silently projected into reference /1.
        with self.assertRaises(TraceMetricsError):
            analyze_traces([{**t,"version":"ares.synthetic.research.trace/1"}])
        bad=copy.deepcopy(t)
        del bad["tasks"][0]["witness"]["owner_validation"]
        bad=public_projection(bad)
        self.assertEqual(analyze_traces([bad])["runs"][0]["observed_completion"],
                         "terminal_claim_missing_evidence")

    def test_v2_regression_and_legacy_v1_remain_separate_from_owner_evidence(self):
        old=complete(); reg=complete()
        reg["run"].update(acceptance_policy="k07-regression",case_elapsed_ms=2500)
        reg=public_projection(reg)
        m=analyze_traces([old,reg,owner_evidence_complete()])
        self.assertEqual(m["source_trace_versions"],["ares.synthetic.research.trace/1","ares.synthetic.research.trace/2"])
        self.assertIsNone(m["source_trace_version"])
        self.assertEqual(m["by_acceptance_policy"]["k07-regression"]["runs_observed"],2)
        self.assertEqual(m["by_acceptance_policy"]["owner-evidence"]["runs_observed"],1)
        self.assertEqual(m["domains"]["parser"]["research_protocol_not_applicable_count"],1)
        self.assertEqual(m["outcomes"]["observed_completion_counts"],{"verified_synthetic_complete":3})

    def test_legacy_guard_rejects_new_v2_counts_and_reasons_in_v1(self):
        baseline=complete()
        for key,value in (("http_attempts",49),("reason","research.case_deadline")):
            bad=copy.deepcopy(baseline);bad["run"][key]=value
            with self.assertRaises(TraceMetricsError):
                analyze_traces([bad])

    def test_cli_file_is_explicit_strict_and_public_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"trace-public.json";p.write_bytes(canonical_json(complete()))
            self.assertEqual(read_public_trace(p),load_json(p.read_bytes()))
            env={"PYTHONDONTWRITEBYTECODE":"1","PYTHONPATH":str(Path(__file__).resolve().parents[1]/"src"),"PATH":os.defpath}
            done=subprocess.run([sys.executable,"-m","ares_core.trace_metrics",str(p),str(p)],
                                env=env,capture_output=True,check=True)
            self.assertEqual(load_json(done.stdout)["documents"]["exact_duplicates_ignored"],1)
            self.assertEqual(done.stderr,b"")
            with patch("ares_core.trace_metrics.os.open") as op:
                with self.assertRaisesRegex(TraceMetricsError,"metrics.public_filename_required"):
                    read_public_trace(Path(tmp)/"trace-owner.enc.json")
                op.assert_not_called()
            linked=Path(tmp)/"trace-public-link.json";linked.symlink_to(p)
            with self.assertRaises(TraceMetricsError):
                read_public_trace(linked)
            p.write_bytes(b'{"version":"x","version":"y"}')
            with self.assertRaises(TraceMetricsError):
                read_public_trace(p)


if __name__ == "__main__":
    unittest.main()
