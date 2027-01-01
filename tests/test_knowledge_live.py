"""K07 CLI contract. The peer speaks HTTP but is NOT a neural model or a paid service."""
import json
import os
import shlex
import subprocess
import sys
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from ares_core.f07_pilot import runtime_binary
from ares_core.knowledge_live import KEY_ENV
from ares_core.research_gateway import _action


ROOT = Path(__file__).resolve().parents[1]
TEST_KEY = "synthetic-test-credential-not-valid-for-any-provider"
PIN = "synthetic-local-001"
EXPLICIT_FEEDBACK = {"problem":"Proposed capture identity failed validation.",
                     "requested":"Clarify the intended naming contract."}


def _tool(owner, name, **args):
    return {"action": "tool", "tool_id": owner + "." + name, "args": args}


def _decision(view, mode):
    name, h = view["domain"], view["history"]
    def observed(tool):
        return next(a["observation"]["material"] for a in h if a.get("tool_id") == name + "." + tool)
    def propose(slot, rule, base=None):
        suffix = "repair" if base is not None else "draft"
        args = {"slot": slot}
        if base is not None:
            args["base"] = base
        return {"action": "propose", "tool_id": name + "." + suffix, "args": args, "rule": rule}
    if mode == "bad_after_finish":
        return {"action":"finish","slot":0} if not h else {"action":"invalid","raw":"FORBIDDEN_REJECTED_BODY"}
    if mode == "invalid":
        return {"action": "invalid", "raw": "FORBIDDEN_REJECTED_BODY"}
    if name == "parser":
        def rule(wrong=False):
            p = observed("probe")
            sample, contract = json.loads(p["sample"]), p["owner_contract"]
            key = contract["discriminator"]
            return {"codec": "json-object", "max_bytes": 4096,
                    "discriminators": [{"key": key, "value": sample[key]}],
                    "captures": [{"name": ("wrong-name" if wrong and k == "user" else k), "key": k,
                                  "required": k not in contract["optional"]} for k in sample if k != key]}
        if mode in ("owner_minimal", "owner_long", "owner_scale"):
            progress = view["host_progress"]
            if not progress["source_evidence_steps"]:
                return _tool(name,"probe",sample=0)
            if not progress["candidate_slots"]:
                return propose(0,rule())
            # Exercise >32 model decisions, retaining authoritative old evidence
            # while provider-visible history remains compact. This is deliberately
            # an inefficient fake policy; never recommend the number as a quota.
            if ((mode == "owner_long" and progress["observed_turns"] < 34) or
                    (mode == "owner_scale" and progress["observed_turns"] < 66)):
                return _tool(name,"capabilities")
            assert progress["finish_slots"] == [0]
            return {"action":"finish","slot":0}
        def draft_run(slot):
            return _tool(name, "run", target="draft", sample=0, slot=slot)
        def test(slot):
            return _tool(name, "evaluate", target="draft", slot=slot)
        seq = ([] if mode == "skip_search" else [
            lambda: _tool(name, "search", mode="source"), lambda: _tool(name, "read", slot=0),
            lambda: _tool(name, "run", target="catalog", sample=0, slot=0)])
        seq += [lambda: _tool(name, "probe", sample=0), lambda: propose(0, rule(mode in ("repair","feedback_defer"))),
                lambda: draft_run(0), lambda: test(0)]
        if len(h) < len(seq):
            return seq[len(h)]()
        checks = [r for r in h if r.get("tool_id") == name + ".evaluate"]
        if mode == "feedback_defer":
            assert not checks[0]["observation"]["data"]["passed"]
            i = len(h) - len(seq)
            if i == 0:
                return {"action":"report_feedback","tool_id":"parser.report_feedback",
                        "args":{"slot":0,"category":"capture","problem":"controls_failed","remedy":"clarify_contract",
                                "blocking":True,"evidence":"validation"}, "feedback":EXPLICIT_FEEDBACK}
            assert all("feedback" not in a for a in h)
            if i == 1:
                assert h[-1]["observation"]["data"]["status"] == "open"
                assert EXPLICIT_FEEDBACK["problem"] not in json.dumps(h)
                return _tool(name,"list_open_feedback",after=0,limit=4)
            if i == 2:
                assert h[-1]["observation"]["data"]["slots"] == [1]
                assert EXPLICIT_FEEDBACK["problem"] not in json.dumps(h)
                return _tool(name,"get_feedback",feedback_slot=1)
            assert h[-1]["observation"]["material"] == EXPLICIT_FEEDBACK
            assert view["host_progress"]["finish_slots"] == []
            return {"action":"defer","reason":"insufficient_information"}
        # Correct only if the real independent evaluator returned a failure; no
        # access to held-outs, domain object, scripted producer or earlier solutions.
        if not checks[0]["observation"]["data"]["passed"]:
            repair = [lambda: propose(2, rule(), base=0), lambda: draft_run(2), lambda: test(2)]
            i = len(h) - len(seq)
            return repair[i]() if i < len(repair) else {"action":"finish", "slot":2}
        return {"action":"finish", "slot":0}
    def downstream(slot=3, base=None):
        source, cat = observed("inspect"), observed("catalog")["contracts"]
        assert source["training"]
        if name == "normalization":
            captures = {c["name"] for c in source["source_rule"]["captures"]}
            fields = []
            for spec in cat["capabilities"]["fields"]:
                assert spec["capture"] in captures
                op = ("enum" if cat["enum"]["field"] == spec["name"] else
                      {"timestamp":"utc-timestamp", "string":"nonempty-string", "integer":"uint-bytes"}[spec["type"]])
                mapping = cat["enum"]["mapping"] if op == "enum" else {}
                fields.append({k: spec[k] for k in ("name","capture","required","unit")} |
                              {"operation":op, "mapping":[{"key":k,"value":v} for k,v in mapping.items()]})
            rule = {"fields": fields}
        else:
            cl, mod = cat["class"], cat["module"]
            rule = {"class_id":cl["id"], "class_version":cl["version"], "condition":cl["condition"],
                    "core":cl["roles"], "module":{k:mod[k] for k in ("id","version","fields")}}
        # Nonzero slot catches a host which guesses that the first draft won.
        return propose(slot, rule, base=base)
    search = lambda: _tool(name, "search", kind="dictionary")
    inspect = lambda: _tool(name, "inspect")
    catalog = lambda: _tool(name,"catalog")
    preview = lambda slot: _tool(name,"preview",slot=slot)
    test = lambda slot: _tool(name,"test",slot=slot)
    stage = lambda slot: _tool(name,"stage",slot=slot)
    if name == "normalization" and mode in ("normalizer_missing_preview", "normalizer_late_search"):
        # Mimic a model which stages and attempts finish with one valid-tool phase
        # missing. It chooses subsequent actions from actual host-verified progress;
        # no hidden expectations, automatic tool insertion, or owner fixture logic.
        skip_preview = mode == "normalizer_missing_preview"
        seq = ([search] if skip_preview else []) + [inspect, catalog, downstream]
        seq += ([] if skip_preview else [lambda: preview(3)])
        seq += [lambda: test(3), lambda: stage(3), lambda: {"action":"finish","slot":3}]
        if len(h) < len(seq):
            if len(h) == len(seq) - 1:
                assert view["host_progress"]["finish_slots"] == []
            return seq[len(h)]()
        progress = view["host_progress"]
        assert any(a["action"] == "finish" for a in h)
        if len(h) == len(seq):
            assert view["issue_code"] == "tool.invalid_arguments"
            row = next(r for r in progress["draft_slots"] if r["slot"] == 3)
            assert row["must_use_fresh_slot"] == (not skip_preview)
            assert "preview" in row["missing"]
            assert "search" in row["missing"] if not skip_preview else "search" not in row["missing"]
        follow = ([lambda: preview(3), lambda: test(3), lambda: stage(3)] if skip_preview else
                  [search, lambda: downstream(4, 3), lambda: preview(4), lambda: test(4), lambda: stage(4)])
        i = len(h) - len(seq)
        if i < len(follow):
            return follow[i]()
        slot = 3 if skip_preview else 4
        assert slot in progress["finish_slots"]
        return {"action":"finish","slot":slot}
    if mode in ("owner_minimal", "owner_long", "owner_scale"):
        # Different valid strategy: honest source and vocabulary inspection,
        # test and stage the actual rule without scripted research ordering.
        seq = [inspect,catalog,downstream,lambda:test(3),lambda:stage(3)]
        return seq[len(h)]() if len(h)<len(seq) else {"action":"finish","slot":3}
    seq = [search, inspect, catalog, downstream, lambda: preview(3), lambda: test(3), lambda: stage(3)]
    if len(h) >= len(seq):
        assert view["host_progress"]["finish_slots"] == [3]
    return seq[len(h)]() if len(h) < len(seq) else {"action":"finish","slot":3}


@contextmanager
def peer(mode):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def do_POST(self):
            try:
                assert self.path == "/v1/chat/completions"
                assert self.headers.get("Authorization") == "Bearer " + TEST_KEY
                payload = self.rfile.read(int(self.headers["Content-Length"]))
                assert not any(word.encode() in payload for word in (
                    TEST_KEY, "check-user", "release-check", "boundary-check", "independent-user",
                    "archive-bad-size", "no-time-zone", "9007199254740992", "unknown-enum"))
                body = json.loads(payload)
                assert body["model"] == PIN and body["store"] is False and body["n"] == 1
                assert body["response_format"]["json_schema"]["strict"] is True
                view = json.loads(body["messages"][1]["content"])
                system = body["messages"][0]["content"]
                progress_text = system.split("\nHost-verified research progress: ",1)[1].split("\nClosed wire schema:",1)[0]
                view["host_progress"] = json.loads(progress_text)
                assert view["protocol"] == "ares.react/1" and "controls" not in view
                self.server.domains.append(view["domain"])
                if mode == "unknown":
                    self.send_response(503); self.end_headers()
                    self.wfile.write(b"FORBIDDEN_PROVIDER_BODY")
                    return
                decision = _decision(view, mode)
                choices = [{"finish_reason":"stop", "message":{"content":json.dumps({"decision":decision})}}]
                tout = 9999 if mode == "overrun" else 16
                data = json.dumps({"model":PIN, "choices":choices,
                       "usage":{"prompt_tokens":32, "completion_tokens":tout,
                                "total_tokens":0 if mode == "bad_total" else 32 + tout}}).encode()
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(data)))
                self.end_headers(); self.wfile.write(data)
            except Exception as e:
                self.server.problems.append(type(e).__name__)
                self.send_error(400)
    server = ThreadingHTTPServer(("127.0.0.1",0), Handler)
    server.domains, server.problems = [], []
    t = threading.Thread(target=server.serve_forever,daemon=True)
    t.start()
    try:
        yield server
    finally:
        server.shutdown(); t.join(); server.server_close()


def cli(args, runtime=None, *, break_accounting=False, extra_env=None, break_trace=False):
    env = {**os.environ, "PYTHONPATH":str(ROOT / "src"), KEY_ENV:TEST_KEY, "OPENAI_API_KEY":"unrelated-synthetic-marker", "PYTHONDONTWRITEBYTECODE":"1"}
    env.update(extra_env or {})
    if runtime:
        env["ARES_RUNTIME_BIN"] = str(runtime)
    command = ["-m","ares_core.knowledge_live"] if not break_accounting else ["-c",
        "from unittest.mock import patch; from ares_core.knowledge_live import main; "
        "patch('ares_core.knowledge_live._account',side_effect=OSError()).start(); raise SystemExit(main())"]
    if break_trace:
        command = ["-c", """from ares_core.knowledge_live import main
from ares_core.research_trace import ResearchTrace, TraceCapacityError
ordinary=ResearchTrace.snapshot
def oversized(self,journal):
    if journal.get("http_attempts",0):
        raise TraceCapacityError()
    return ordinary(self,journal)
ResearchTrace.snapshot=oversized
raise SystemExit(main())
"""]
    p = subprocess.run([sys.executable,*command,*map(str,args)],cwd=ROOT,env=env,
                       capture_output=True,text=True,timeout=180)
    assert TEST_KEY not in (p.stdout+p.stderr)
    return p.returncode, json.loads(p.stdout) if p.stdout else None, p.stderr


def flags(path, server, *, policy="activate-synthetic-if-passed", count=38, input_cap=131072,
          acceptance="k07-regression", case_seconds=900, output_cap=2048, corrections=1, io_seconds=45,
          task_models=120,task_tools=240):
    return ["--execute","--model",PIN,"--endpoint",f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
            "--allow-loopback-http","--route","customer_local","--payer","customer","--currency","USD",
            "--input-rate","1","--output-rate","2","--max-input-tokens",input_cap,"--max-output-tokens",output_cap,
            "--max-cost","0.20","--max-call-cost","0.17","--max-calls",count,
            "--task-model-calls",task_models,"--task-tool-calls",task_tools,
            "--provider-max-concurrent",12,"--provider-requests-per-minute",120,
            "--provider-context-tokens",138000,"--provider-max-output-tokens",16384,
            "--case-timeout-seconds",case_seconds,"--timeout-seconds",io_seconds,"--finish-corrections",corrections,
            "--acceptance-policy",acceptance,"--activation-policy",policy,"--state-dir",path]


class ProtectedFeedbackWire(unittest.TestCase):
    def test_report_feedback_is_separate_from_f03_args_and_only_registered_owner(self):
        args_schema = {"type":"object","properties":{"slot":{"type":"integer","minimum":0,"maximum":7}},
                       "required":["slot"],"additionalProperties":False}
        env = {"view":{"domain":"parser", "tools":[
            {"name":"parser.report_feedback","effect":"draft_mutation","input":args_schema},
            {"name":"parser.get_feedback","effect":"read","input":args_schema}]}, "authoring":None}
        action = {"action":"report_feedback","tool_id":"parser.report_feedback","args":{"slot":2},
                  "feedback":{"problem":"Boundary case failed.","requested":"Supply an example."}}
        self.assertEqual(_action(action,env),action)
        self.assertEqual(_action({**action,"action":"tool"},env)["action"],"invalid")
        bare = {k:v for k,v in action.items() if k != "feedback"}
        self.assertEqual(_action(bare,env)["action"],"invalid")
        self.assertEqual(_action({**action,"tool_id":"parser.get_feedback"},env)["action"],"invalid")
        self.assertEqual(_action({**action,"tool_id":"taxonomy.report_feedback"},env)["action"],"invalid")
        self.assertEqual(_action({**action,"args":{"slot":2,"problem":"Not a typed argument."}},env)["action"],"invalid")
        self.assertEqual(_action({**action,"feedback":{"problem":"x"*181,"requested":"Supply an example."}},env)["action"],"invalid")
        self.assertEqual(_action({**action,"feedback":{"problem":"Visit https://sample.invalid", "requested":"Inspect."}},env)["action"],"invalid")
        self.assertEqual(_action({**action,"feedback":{"problem":"first\nsecond", "requested":"Inspect."}},env)["action"],"invalid")
        self.assertEqual(_action({"action":"tool","tool_id":"parser.get_feedback","args":{"slot":2}},env)["action"],"tool")


class LiveDefaults(unittest.TestCase):
    def test_included_plan_requires_exact_manual_owner_context_and_no_route_override(self):
        # A fixed nonexistent runtime is an independent stop BEFORE key lookup or
        # any HTTP, including when all profile authorization checks have passed.
        base = ["--execute","--github-confirmed-chat-plan","--route","customer_provider","--payer","customer",
                "--currency","RUB","--input-rate","0","--output-rate","0","--max-cost","0","--max-call-cost","0",
                "--max-calls","36","--max-input-tokens","65536","--max-output-tokens","4096",
                "--task-model-calls","120","--task-tool-calls","240",
                "--provider-max-concurrent","12","--provider-requests-per-minute","120",
                "--provider-context-tokens","138000","--provider-max-output-tokens","16384",
                "--case-timeout-seconds","900","--timeout-seconds","45","--finish-corrections","1",
                "--acceptance-policy","k07-regression",
                "--activation-policy","admit-only","--state-dir","unused","--runtime","/absent/k07-test-only"]
        env = {"GITHUB_ACTIONS":"true","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REPOSITORY":"antonbezkrovnyy/ares",
               "GITHUB_REF":"refs/heads/main","GITHUB_ACTOR":"antonbezkrovnyy","GITHUB_RUN_ATTEMPT":"1",
               "ARES_INCLUDED_CHAT_CONFIRMED":"true","ARES_APPROVED_CHAT_BASE_URL":"https://sample.invalid/v1",
               "ARES_APPROVED_CHAT_MODEL":PIN}
        for args, changes, why in [
            (base, {}, "config.rust_runtime_required"),
            (base, {"GITHUB_RUN_ATTEMPT":"2"}, "config.included_plan_not_authorized"),
            (base, {"ARES_INCLUDED_CHAT_CONFIRMED":"false"}, "config.included_plan_not_authorized"),
            (base+["--endpoint","https://other.invalid/v1/chat/completions"], {}, "config.included_plan_not_authorized"),
            (base+["--max-calls","361"], {}, "config.representation_call_limit"),
            (base+["--task-model-calls","121"], {}, "config.representation_task_limit"),
            (base+["--task-tool-calls","241"], {}, "config.representation_task_limit"),
            (base+["--provider-requests-per-minute","121"], {}, "config.included_plan_limit_exceeded"),
            (base+["--max-calls","96"], {}, "config.rust_runtime_required")]:
            rc,r,_ = cli(args, extra_env={**env, **changes})
            self.assertEqual((rc,r["reason"],r["http_attempts"]),(1,why,0),r)

    def test_dry_run_and_explicit_no_network(self):
        with TemporaryDirectory() as tmp:
            d = Path(tmp)/"unsent"
            with peer("ok") as server:
                args = flags(d,server)
                code, res, _ = cli(args[1:])
                self.assertEqual((code,res["status"],server.domains,d.exists()),(0,"no_network",[],False))
                code,res,_ = cli(["--execute","--state-dir",d])
                self.assertEqual((code,res["reason"],server.domains,d.exists()),
                                 (1,"config.explicit_options_required",[],False))
                cost = args.index("--max-call-cost")+1
                args[cost] = "0.01"
                code,res,_ = cli(args)
                self.assertEqual((code,res["reason"],server.domains,d.exists()),
                                 (1,"config.inconsistent_cost_limits",[],False))
        code,res,err = cli(["--credential",TEST_KEY])
        self.assertEqual((code,res),(2,None))
        self.assertIn("Never pass",err)


@unittest.skipUnless(runtime_binary(), "build trusted Rust binary or supply ARES_RUNTIME_BIN")
class LiveHttpPath(unittest.TestCase):
    def run_study(self, temp, server, *, break_accounting=False, break_trace=False, **kwargs):
        # Exercise the real executable. A wrapper denies even startup if the CLI's
        # model credential escaped into the Rust child's environment, including on reuse.
        exe = Path(temp)/"key-free-runtime"
        check = '#!/bin/sh\n[ -z "${ARES_MODEL_API_KEY+x}${OPENAI_API_KEY+x}" ] || exit 89\nexec '+shlex.quote(str(runtime_binary()))+' "$@"\n'
        exe.write_text(check); exe.chmod(0o700)
        state = Path(temp)/"run"
        code, res, err = cli(flags(state,server,**kwargs),exe,break_accounting=break_accounting,break_trace=break_trace)
        self.assertFalse(server.problems,server.problems)
        self.assertEqual(err,"")
        self.assertEqual(json.loads((state/"report.json").read_text()),res)
        self.assertEqual(res["http_attempts"],len(server.domains))
        self.assertEqual(state.stat().st_mode & 0o077,0)
        leaked = (TEST_KEY.encode(), b"FORBIDDEN_PROVIDER_BODY", b"FORBIDDEN_REJECTED_BODY")
        for p in state.rglob("*"):
            if p.is_file():
                self.assertFalse(any(s in p.read_bytes() for s in leaked),p.name)
        return code,res,state

    def test_real_cli_three_domains_repair_gate_replay_independent_reuse(self):
        with TemporaryDirectory() as tmp, peer("repair") as server:
            code,res,_ = self.run_study(tmp,server)
            self.assertEqual((code,res.get("reason"),res["status"]),(0,None,"verified_replay_and_reuse"),res)
            self.assertEqual([t["domain"] for t in res["tasks"]],["parser","normalization","taxonomy"])
            self.assertEqual([t["witness"]["slot"] for t in res["tasks"]],[2,3,3])
            self.assertEqual([t["model_calls"] for t in res["tasks"]],[11,8,8])
            self.assertEqual(res["http_attempts"],27)
            self.assertTrue(res["gate"]["passed"])
            self.assertNotEqual(res["baseline_bundle"],res["active_bundle"])
            self.assertEqual(res["replay"]["attempt"],2)
            self.assertEqual(res["second_observation"]["additional_model_calls"],0)
            self.assertTrue(res["second_observation"]["fresh_runtime_process"])
            self.assertEqual(res["second_observation"]["class"],"document.read")
            self.assertEqual([r["state"] for r in res["requirements"]],["SATISFIED","SATISFIED"])
            self.assertEqual(res["accounting"]["confirmed_cost"],"0.001728")
            self.assertEqual(res["accounting"]["unsettled_calls"],0)

    def test_admit_only_keeps_active_pin_and_skips_replay(self):
        with TemporaryDirectory() as tmp, peer("ok") as server:
            code,r,_ = self.run_study(tmp,server,policy="admit-only")
            self.assertEqual((code,r["status"],r["activated"]),(0,"admitted_not_activated",False),r)
            self.assertEqual(r["active_bundle"],r["baseline_bundle"])
            self.assertNotEqual(r["active_bundle"],r["admitted_bundle"])
            self.assertIsNone(r["replay"]); self.assertIsNone(r["second_observation"])

    def test_passing_candidate_without_search_is_not_published(self):
        with TemporaryDirectory() as tmp, peer("skip_search") as server:
            code,r,_ = self.run_study(tmp,server)
            self.assertEqual((code,r["reason"],r["tasks"][0]["state"]),
                             (1,"research.missing_tool_evidence","BLOCKED"),r)
            self.assertEqual(r["tasks"][0]["finish_rejections"],2)
            self.assertGreater(r["tasks"][0]["model_calls"],0)
            self.assertIn("search",r["tasks"][0]["missing_phases"])
            self.assertEqual(r["published_rule_refs"],[])
            self.assertFalse(r["activated"])

    def test_normalization_missing_preview_or_late_search_recovers_inside_same_task(self):
        for mode, slot, calls in (("normalizer_missing_preview",3,11), ("normalizer_late_search",4,13)):
            with self.subTest(mode=mode), TemporaryDirectory() as tmp, peer(mode) as server:
                code,r,_ = self.run_study(tmp,server)
                self.assertEqual((code,r["status"]),(0,"verified_replay_and_reuse"),r)
                n = r["tasks"][1]
                self.assertEqual((n["domain"],n["state"],n["witness"]["slot"],n["model_calls"],n["finish_rejections"]),
                                 ("normalization","SUCCEEDED",slot,calls,1),r)
                self.assertEqual(server.domains.count("normalization"),calls)
                self.assertEqual(r["accounting"]["unsettled_calls"],0)

    def test_owner_validated_can_choose_shorter_true_research_path(self):
        with TemporaryDirectory() as tmp, peer("owner_minimal") as server:
            code,r,d = self.run_study(tmp,server,acceptance="owner-evidence",count=60,input_cap=65536,output_cap=16384,
                                      case_seconds=3600,io_seconds=900)
            self.assertEqual((code,r["status"],r["http_attempts"]),(0,"verified_replay_and_reuse",15),r)
            self.assertEqual([t["model_calls"] for t in r["tasks"]],[3,6,6])
            self.assertTrue(all(t["witness"]["owner_validation"] for t in r["tasks"]))
            trace=json.loads((d/"trace-public.json").read_text())
            self.assertEqual(trace["version"],"ares.synthetic.research.trace/3")
            self.assertTrue(all(t["analysis"]["false_acceptance"] is None for t in trace["tasks"]))
            from ares_core.trace_metrics import analyze_traces, validate_public_trace
            self.assertEqual(validate_public_trace(trace),trace)
            observed,=analyze_traces([trace])["runs"]
            self.assertEqual(observed["observed_completion"],"verified_synthetic_complete")
            self.assertEqual(observed["metrics"]["turn_rows_observed"],15)

    def test_http_owner_evidence_over64_decisions_with_old_source_receipt(self):
        with TemporaryDirectory() as tmp, peer("owner_scale") as server:
            code,r,d = self.run_study(tmp,server,acceptance="owner-evidence",count=90,input_cap=110000,output_cap=16384,
                                      task_models=120,task_tools=240,case_seconds=3600,io_seconds=900)
            self.assertEqual((code,r["status"],r["http_attempts"]),(0,"verified_replay_and_reuse",79),r)
            self.assertEqual([t["model_calls"] for t in r["tasks"]],[67,6,6])
            self.assertTrue(r["tasks"][0]["witness"]["owner_validation"])
            trace=json.loads((d/"trace-public.json").read_text())
            self.assertEqual(trace["version"],"ares.synthetic.research.trace/3")
            self.assertEqual(len(trace["tasks"][0]["turns"]),67)

    def test_owner_evidence_survives_compaction_without_per_domain_16_or_32_cap(self):
        with TemporaryDirectory() as tmp, peer("owner_long") as server:
            code,r,_ = self.run_study(tmp,server,acceptance="owner-evidence",count=64,input_cap=110000,output_cap=16384)
            self.assertEqual((code,r["status"],r["http_attempts"]),(0,"verified_replay_and_reuse",47),r)
            self.assertEqual([t["model_calls"] for t in r["tasks"]],[35,6,6])
            self.assertTrue(r["tasks"][0]["witness"]["owner_validation"])

    def test_model_records_explicit_feedback_and_reads_it_under_own_scope_before_deferral(self):
        with TemporaryDirectory() as tmp, peer("feedback_defer") as server:
            code,r,_ = self.run_study(tmp,server)
            task = r["tasks"][0]
            self.assertEqual((code,task["state"],task["deferred"],r["http_attempts"]),
                             (1,"WAIT_INPUT","insufficient_information",11),r)
            self.assertEqual([a["tool"] for a in task["feedback"]],["parser.report_feedback"])
            self.assertEqual(task["feedback"][0]["args"]["problem"],"controls_failed")
            self.assertNotIn(EXPLICIT_FEEDBACK["problem"],json.dumps(r))
            self.assertNotIn(EXPLICIT_FEEDBACK["requested"],json.dumps(r))
            self.assertEqual(r["published_rule_refs"],[])
            self.assertFalse(r["activated"])

    def test_invalid_wire_after_semantic_finish_correction_still_stops(self):
        with TemporaryDirectory() as tmp, peer("bad_after_finish") as server:
            code,r,_ = self.run_study(tmp,server)
            self.assertEqual((code,len(server.domains),r["tasks"][0]["state"]),(1,2,"BLOCKED"),r)
            self.assertEqual(r["tasks"][0]["finish_rejections"],1)
            self.assertEqual(r["tasks"][0]["reason"],"tool.invalid_arguments")
            self.assertFalse(r["activated"])

    def test_trace_capacity_after_paid_or_unknown_handoff_persists_safe_final_accounting(self):
        for mode, expected in (("ok","settled"),("unknown","unknown")):
            with self.subTest(mode=mode),TemporaryDirectory() as tmp,peer(mode) as server:
                code,r,d=self.run_study(tmp,server,break_trace=True)
                self.assertEqual((code,r["status"],r["http_attempts"]),(1,"stopped",1),r)
                self.assertEqual(r["trace_status"],"trace.capacity_exceeded")
                self.assertEqual([c["state"] for c in r["accounting"]["calls"]],[expected])
                public=json.loads((d/"trace-public.json").read_text())
                self.assertEqual(public["run"]["trace_status"],"trace.capacity_exceeded")
                self.assertEqual([t["state"] for p in public["tasks"] for t in p["turns"]],[expected])
                from ares_core.trace_metrics import analyze_traces
                observed,=analyze_traces([public])["runs"]
                self.assertEqual(observed["observed_completion"],"trace_evidence_omitted")
                self.assertIsNone(observed["metrics"]["tokens"]["input"]["confirmed_total"])
                self.assertEqual(observed["metrics"]["action_evidence"]["status"],"omitted")
                self.assertFalse(r["activated"])
                self.assertEqual(r["published_rule_refs"],[])
                if expected=="unknown":
                    self.assertIsNone(r["accounting"]["confirmed_cost"])
                    self.assertEqual(r["accounting"]["unsettled_calls"],1)
                else:
                    self.assertIsNotNone(r["accounting"]["confirmed_cost"])
                    self.assertEqual(r["accounting"]["unsettled_calls"],0)

    def test_first_uncertain_http_is_not_retried_or_overwritten(self):
        with TemporaryDirectory() as tmp, peer("unknown") as server:
            code,r,d = self.run_study(tmp,server)
            self.assertEqual((code,r["tasks"][0]["state"],len(server.domains)),(1,"WAIT_RETRY",1),r)
            self.assertEqual(r["accounting"]["unsettled_calls"],1)
            self.assertEqual(r["accounting"]["calls"][0]["state"],"unknown")
            self.assertNotEqual(r["accounting"]["outstanding_reserved_cost"],"0")
            before = (d/"report.json").read_bytes()
            code,r,_ = cli(flags(d,server))
            self.assertEqual((code,r["reason"],len(server.domains)),
                             (1,"config.new_private_state_directory_required",1))
            self.assertEqual((d/"report.json").read_bytes(),before)

    def test_unreadable_ledger_after_http_never_reports_zero_or_confirmed(self):
        with TemporaryDirectory() as tmp, peer("invalid") as server:
            code,r,_ = self.run_study(tmp,server,break_accounting=True)
            self.assertEqual((code,r["reason"],r["http_attempts"]),(1,"accounting.reconciliation_required",1))
            self.assertEqual(r["accounting"]["status"],"reconciliation_required")
            self.assertIsNone(r["accounting"]["confirmed_cost"])
            self.assertIsNone(r["accounting"]["outstanding_reserved_cost"])

    def test_contradictory_optional_total_is_unknown_and_not_retried(self):
        with TemporaryDirectory() as tmp, peer("bad_total") as server:
            code,r,_ = self.run_study(tmp,server)
            self.assertEqual((code,r["http_attempts"],r["accounting"]["calls"][0]["state"]),(1,1,"unknown"))

    def test_known_invalid_or_overrun_has_one_settled_charge_and_no_retry(self):
        for mode in ("invalid","overrun"):
            with self.subTest(mode=mode), TemporaryDirectory() as tmp, peer(mode) as server:
                code,r,_ = self.run_study(tmp,server)
                self.assertEqual((code,len(server.domains),r["accounting"]["calls"][0]["state"]),(1,1,"settled"),r)
                self.assertEqual(r["accounting"]["confirmed_cost"],"0.02003" if mode=="overrun" else "0.000064")
                self.assertFalse(r["activated"])

    def test_input_and_total_call_caps_fail_before_next_handoff(self):
        with TemporaryDirectory() as tmp, peer("ok") as server:
            code,r,_ = self.run_study(tmp,server,input_cap=1)
            self.assertEqual((code,r["tasks"][0]["state"],len(server.domains)),(1,"WAIT_RESOURCE",0),r)
        with TemporaryDirectory() as tmp, peer("ok") as server:
            code,r,_ = self.run_study(tmp,server,count=9)
            self.assertEqual((code,r["tasks"][-1]["state"],len(server.domains)),(1,"WAIT_RESOURCE",9),r)
            self.assertEqual([v["domain"] for v in r["published_rule_refs"]],["parser"])
            self.assertFalse(r["activated"])
