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


ROOT = Path(__file__).resolve().parents[1]
TEST_KEY = "synthetic-test-credential-not-valid-for-any-provider"
PIN = "synthetic-local-001"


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
        def draft_run(slot):
            return _tool(name, "run", target="draft", sample=0, slot=slot)
        def test(slot):
            return _tool(name, "evaluate", target="draft", slot=slot)
        seq = ([] if mode == "skip_search" else [
            lambda: _tool(name, "search", mode="source"), lambda: _tool(name, "read", slot=0),
            lambda: _tool(name, "run", target="catalog", sample=0, slot=0)])
        seq += [lambda: _tool(name, "probe", sample=0), lambda: propose(0, rule(mode == "repair")),
                lambda: draft_run(0), lambda: test(0)]
        if len(h) < len(seq):
            return seq[len(h)]()
        checks = [r for r in h if r.get("tool_id") == name + ".evaluate"]
        # Correct only if the real independent evaluator returned a failure; no
        # access to held-outs, domain object, scripted producer or earlier solutions.
        if not checks[0]["observation"]["data"]["passed"]:
            repair = [lambda: propose(2, rule(), base=0), lambda: draft_run(2), lambda: test(2)]
            i = len(h) - len(seq)
            return repair[i]() if i < len(repair) else {"action":"finish", "slot":2}
        return {"action":"finish", "slot":0}
    def downstream():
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
        return propose(3, rule)
    seq = [lambda: _tool(name, "search", kind="dictionary"), lambda: _tool(name, "inspect"),
           lambda: _tool(name,"catalog"), downstream, lambda: _tool(name,"preview",slot=3),
           lambda: _tool(name,"test",slot=3), lambda: _tool(name,"stage",slot=3)]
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


def cli(args, runtime=None, *, break_accounting=False, extra_env=None):
    env = {**os.environ, "PYTHONPATH":str(ROOT / "src"), KEY_ENV:TEST_KEY, "OPENAI_API_KEY":"unrelated-synthetic-marker", "PYTHONDONTWRITEBYTECODE":"1"}
    env.update(extra_env or {})
    if runtime:
        env["ARES_RUNTIME_BIN"] = str(runtime)
    command = ["-m","ares_core.knowledge_live"] if not break_accounting else ["-c",
        "from unittest.mock import patch; from ares_core.knowledge_live import main; "
        "patch('ares_core.knowledge_live._account',side_effect=OSError()).start(); raise SystemExit(main())"]
    p = subprocess.run([sys.executable,*command,*map(str,args)],cwd=ROOT,env=env,
                       capture_output=True,text=True,timeout=180)
    assert TEST_KEY not in (p.stdout+p.stderr)
    return p.returncode, json.loads(p.stdout) if p.stdout else None, p.stderr


def flags(path, server, *, policy="activate-synthetic-if-passed", count=38, input_cap=131072):
    return ["--execute","--model",PIN,"--endpoint",f"http://127.0.0.1:{server.server_port}/v1/chat/completions",
            "--allow-loopback-http","--route","customer_local","--payer","customer","--currency","USD",
            "--input-rate","1","--output-rate","2","--max-input-tokens",input_cap,"--max-output-tokens",2048,
            "--max-cost","0.20","--max-call-cost","0.14","--max-calls",count,
            "--activation-policy",policy,"--state-dir",path]


class LiveDefaults(unittest.TestCase):
    def test_included_plan_requires_exact_manual_owner_context_and_no_route_override(self):
        # A fixed nonexistent runtime is an independent stop BEFORE key lookup or
        # any HTTP, including when all profile authorization checks have passed.
        base = ["--execute","--github-confirmed-chat-plan","--route","customer_provider","--payer","customer",
                "--currency","RUB","--input-rate","0","--output-rate","0","--max-cost","0","--max-call-cost","0",
                "--max-calls","36","--max-input-tokens","65536","--max-output-tokens","4096",
                "--activation-policy","admit-only","--state-dir","unused","--runtime","/absent/k07-test-only"]
        env = {"GITHUB_ACTIONS":"true","GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REPOSITORY":"antonbezkrovnyy/ares",
               "GITHUB_REF":"refs/heads/main","GITHUB_ACTOR":"antonbezkrovnyy","GITHUB_RUN_ATTEMPT":"1",
               "ARES_INCLUDED_CHAT_CONFIRMED":"true","ARES_APPROVED_CHAT_BASE_URL":"https://sample.invalid/v1",
               "ARES_APPROVED_CHAT_MODEL":PIN}
        for args, changes, why in [
            (base, {}, "config.rust_runtime_required"),
            (base, {"GITHUB_RUN_ATTEMPT":"2"}, "config.included_plan_not_authorized"),
            (base, {"ARES_INCLUDED_CHAT_CONFIRMED":"false"}, "config.included_plan_not_authorized"),
            (base+["--endpoint","https://other.invalid/v1/chat/completions"], {}, "config.included_plan_not_authorized")]:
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
    def run_study(self, temp, server, *, break_accounting=False, **kwargs):
        # Exercise the real executable. A wrapper denies even startup if the CLI's
        # model credential escaped into the Rust child's environment, including on reuse.
        exe = Path(temp)/"key-free-runtime"
        check = '#!/bin/sh\n[ -z "${ARES_MODEL_API_KEY+x}${OPENAI_API_KEY+x}" ] || exit 89\nexec '+shlex.quote(str(runtime_binary()))+' "$@"\n'
        exe.write_text(check); exe.chmod(0o700)
        state = Path(temp)/"run"
        code, res, err = cli(flags(state,server,**kwargs),exe,break_accounting=break_accounting)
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
                             (1,"research.missing_tool_evidence","SUCCEEDED"),r)
            self.assertEqual(r["published_rule_refs"],[])
            self.assertFalse(r["activated"])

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
