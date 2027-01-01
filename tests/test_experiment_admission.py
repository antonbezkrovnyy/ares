import unittest
from ares_core.llm_provider import ProviderConfig, ProposalError
from ares_core.research_gateway import ResearchProviderConfig
from ares_core.research_trace import _task, public_projection
from ares_core.experiment_admission import (
    AdmissionError, CaseClock, CONFIRMED_CHAT_PLAN, ExperimentAdmission, OWNER_EVIDENCE,
    ProviderPlan, REGRESSION, TASK_DECISION_LIMIT, TRACE_CALL_LIMIT, TASK_TOOL_LIMIT)


class FakeClock:
    def __init__(self): self.t = 0.0
    def now(self): return self.t
    def wait(self, seconds): self.t += seconds


class AdmissionTests(unittest.TestCase):
    def policy(self, **changes):
        return ExperimentAdmission(**({"plan":CONFIRMED_CHAT_PLAN,"calls":90,"input_tokens":100000,
            "output_tokens":16384,"case_timeout_seconds":900,"io_timeout_seconds":45.5,
            "finish_corrections":0,"acceptance_policy":OWNER_EVIDENCE}|changes))

    def test_confirmed_plan_and_owner_budget_are_distinct(self):
        p = self.policy(case_timeout_seconds=3600,io_timeout_seconds=900)
        self.assertEqual((p.plan.max_concurrent,p.plan.requests_per_minute,p.plan.context_tokens,p.plan.max_completion_tokens),
                         (12,120,138000,16384))
        self.assertEqual(p.calls,90)
        self.assertEqual(p.task_ceiling(),90)
        explicit=self.policy(calls=360,task_model_calls=120,task_tool_calls=240)
        self.assertEqual((explicit.task_ceiling(),explicit.task_tool_ceiling()),(120,240))
        self.assertEqual(explicit.report()["representation"]["domain_tool_invocations"],TASK_TOOL_LIMIT)
        self.assertEqual(self.policy(calls=7).task_ceiling(),7)
        self.assertEqual(p.report()["run"]["io_timeout_ms"],900000)
        args = ("http://127.0.0.1:9/v1/chat/completions","fake.model","KEY","customer_local","customer","USD","0","0")
        self.assertEqual(ResearchProviderConfig(*args,timeout_seconds=900,allow_loopback_http=True).timeout_seconds,900)
        with self.assertRaisesRegex(ProposalError,"provider.config_invalid"):
            ProviderConfig(*args,timeout_seconds=900,allow_loopback_http=True)
        self.assertEqual(p.report()["representation"]["trace_calls"],TRACE_CALL_LIMIT)
        for fields,reason in [({"calls":TRACE_CALL_LIMIT+1},"config.representation_call_limit"),
                              ({"output_tokens":16385},"config.provider_context_or_output_limit"),
                              ({"input_tokens":138000-16384+1},"config.provider_context_or_output_limit"),
                              ({"finish_corrections":5},"config.representation_correction_limit"),
                              ({"case_timeout_seconds":20,"io_timeout_seconds":21},"config.invalid_io_timeout")]:
            with self.subTest(fields=fields),self.assertRaisesRegex(AdmissionError,reason):
                self.policy(**fields)

    def test_v2_representation_task_receipt_bound_does_not_fall_back_to_legacy48(self):
        row={"domain":"parser","state":"RUNNING","model_calls":60,"tool_calls":60,
             "turns":[{"decision":{"action":"tool","tool_id":"parser.capabilities","args":{}}}
                      for _ in range(60)]}
        with self.assertRaisesRegex(ValueError,"trace.limit"):
            _task("parser",row)
        p=_task("parser",row,OWNER_EVIDENCE)
        self.assertEqual(len(p["turns"]),60)
        self.assertEqual(p["model_calls"],60)
        report=public_projection({"run":{"acceptance_policy":OWNER_EVIDENCE},"tasks":[p]})
        self.assertEqual(public_projection(report),report)
        self.assertIsNone(report["tasks"][0]["analysis"]["false_acceptance"])

    def test_sliding_rate_window_and_case_deadline(self):
        f=FakeClock()
        p=self.policy(plan=ProviderPlan(12,2,138000,16384),case_timeout_seconds=61)
        c=CaseClock(p,now=f.now,wait=f.wait)
        c.before_intent(); c.on_handoff()
        c.before_intent(); c.on_handoff()
        c.before_intent()
        self.assertEqual(f.t,60)
        c.on_handoff(); f.t=61
        with self.assertRaisesRegex(AdmissionError,"research.case_deadline"):
            c.before_intent()
        # A wait that cannot fit the case is rejected without advancing time.
        f=FakeClock()
        c=CaseClock(self.policy(plan=ProviderPlan(1,1,138000,16384),case_timeout_seconds=10,io_timeout_seconds=1),now=f.now,wait=f.wait)
        c.before_intent(); c.on_handoff()
        with self.assertRaisesRegex(AdmissionError,"research.case_deadline"):
            c.before_intent()
        self.assertEqual(f.t,0)

