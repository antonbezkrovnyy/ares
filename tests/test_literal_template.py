"""Generic F05 literal-template deterministic grammar and K03/K05 regression.

Only independently constructed synthetic fixture rows are checked in. The
operator's real source corpus is evaluated separately, not copied here.
"""
from copy import deepcopy
import json
import unittest

from ares_core.contracts import canonical_json
from ares_core.domains.rules import parser_shape
from ares_core.llm_provider import _materialize
from ares_core.parser_controls import evaluate_parser, probe_format, run_parser
from ares_core.parser_research import ParserResearchDomain
from ares_core.research_gateway import _script_rule
from ares_core.domains import demo_scope

SOURCE = "synthetic.acl-notice"
PARTS = (
    ("<", "pri", "uint", 1), (">", "event_time_local", "words", 4),
    (" ", "host", "token", 1), (" : %ASA-", "severity", "uint", 1),
    ("-106100: access-list ", "acl", "token", 1), (" ", "action", "token", 1),
    (" ", "protocol", "token", 1), (" ", "src_zone", "token", 1),
    ("/", "src_ip", "ipv4", 1), ("(", "src_port", "uint", 1),
    (") -> ", "dst_zone", "token", 1), ("/", "dst_ip", "ipv4", 1),
    ("(", "dst_port", "uint", 1), (") hit-cnt ", "hit_count", "uint", 1),
    (" ", "hit_status", "words", 2), (" [", "hash1", "hex", 1), (", ", "hash2", "hex", 1),
)


def rule(parts=PARTS, suffix="]", *, source=SOURCE, id_="synthetic.acl.notice", maximum=4096):
    return {"format": "ares.parser/1.0.0", "id": id_, "version": "1.0.0", "source": source,
            "capture_schema": "1.0.0", "codec": "literal-template", "max_bytes": maximum,
            "discriminators": {}, "captures": [{"name": k, "key": k, "required": True} for _, k, _, _ in parts],
            "template": {"parts": [{"literal": l, "key": k, "mode": m, "words": w} for l, k, m, w in parts],
                         "suffix": suffix}}


def owner_row(id_, category, *, timestamp, host, action, protocol, acl, a_ip, a_port, b_ip, b_port,
              count, status, hash1, hash2, a_zone="lab-external", b_zone="lab-dmz", severity="4", pri="132"):
    # Independent source emitter + expected capture meanings, not generated from
    # the target template, actual evaluation, or model. TEST-NET addresses only.
    raw = (f"<{pri}>{timestamp} {host} : %ASA-{severity}-106100: access-list {acl} {action} "
           f"{protocol} {a_zone}/{a_ip}({a_port}) -> {b_zone}/{b_ip}({b_port}) "
           f"hit-cnt {count} {status} [{hash1}, {hash2}]")
    values = dict(pri=pri, event_time_local=timestamp, host=host, severity=severity, acl=acl,
                  action=action, protocol=protocol, src_zone=a_zone, src_ip=a_ip, src_port=a_port,
                  dst_zone=b_zone, dst_ip=b_ip, dst_port=b_port, hit_count=count,
                  hit_status=status, hash1=hash1, hash2=hash2)
    return {"id": id_, "category": category, "raw": raw,
            "expected": {"outcome": "unique_match", "residual": "", "captures": {
                k: {"state": "present", "path": "template:" + k, "value": v} for k, v in values.items()}}}


def negative(id_, raw):
    return {"id": id_, "category": "negative", "raw": raw,
            "expected": {"outcome": "unknown_format", "captures": None, "residual": raw}}


def owner_suites():
    training = owner_row("train", "positive", timestamp="Apr 12 2024 10:11:12", host="demo-router",
                         action="denied", protocol="tcp", acl="LAB-A", a_ip="192.0.2.11", a_port="1024",
                         b_ip="198.51.100.13", b_port="22", count="1", status="first hit",
                         hash1="0x1234", hash2="0x0")
    positive = owner_row("pos", "positive", timestamp="May 13 2025 15:13:45", host="fw-a/LAB",
                         action="permitted", protocol="udp", acl="LAB-B", a_ip="203.0.113.21", a_port="53",
                         b_ip="192.0.2.14", b_port="65432", count="9", status="first hit",
                         hash1="0xABCDEF", hash2="0x01", severity="6", a_zone="lab-other", b_zone="lab-in")
    boundary = owner_row("boundary", "boundary", timestamp="May  1 2025 00:00:01", host="router-x",
                         action="denied", protocol="udp", acl="ABC_", a_ip="0.0.0.0", a_port="0",
                         b_ip="255.255.255.255", b_port="65535", count="0", status="first hit",
                         hash1="0x0", hash2="0xF", pri="191")
    blind = owner_row("blind", "positive", timestamp="Jun 23 2026 23:59:59", host="unseen-router",
                      action="permitted", protocol="tcp", acl="BLIND-ACL-NEVER-MODEL",
                      a_ip="192.0.2.22", a_port="61234", b_ip="203.0.113.16", b_port="443",
                      count="19", status="300-second interval", hash1="0xe", hash2="0x8765", severity="5")
    blind_boundary = owner_row("blind-boundary", "boundary", timestamp="Dec  9 2026 00:00:00", host="router-b",
                               action="denied", protocol="tcp", acl="BLIND-OTHER", a_ip="198.51.100.0",
                               a_port="7", b_ip="203.0.113.255", b_port="9", count="1",
                               status="first hit", hash1="0x0", hash2="0xA")
    adaptive = [positive, boundary,
                negative("wrong-family", positive["raw"].replace("106100", "106023")),
                negative("bad-ip", positive["raw"].replace("203.0.113.21", "203.0.113.999")),
                negative("trailing", positive["raw"] + " junk"),
                negative("bad-port", positive["raw"].replace("(53)", "(abc)")),
                negative("bad-hex", positive["raw"].replace("0xABCDEF", "0xZ"))]
    blind_cases = [blind, blind_boundary, negative("blind-wrong-arrow", blind["raw"].replace(" -> ", " => "))]
    return training["raw"], adaptive, blind_cases


class LiteralTemplateTests(unittest.TestCase):
    def test_exact_capture_path_residual_and_independent_blind(self):
        train, adaptive, blind = owner_suites()
        target = rule()
        self.assertEqual(probe_format(train)["format"], "literal-template")
        report = evaluate_parser(target, adaptive)
        self.assertTrue(report["passed"], report["rows"])
        blind_report = evaluate_parser(target, blind)
        self.assertTrue(blind_report["passed"], blind_report["rows"])
        self.assertTrue(set(r["sample_digest"] for r in report["rows"]).isdisjoint(
                        {r["sample_digest"] for r in blind_report["rows"]}))
        result = run_parser(target, train, source=SOURCE)
        self.assertEqual(result["outcome"], "unique_match")
        self.assertEqual(len(result["captures"]), len(PARTS))
        self.assertEqual(result["residual"], "")
        self.assertEqual(result["captures"]["event_time_local"]["value"], "Apr 12 2024 10:11:12")
        self.assertEqual(result["captures"]["src_ip"]["path"], "template:src_ip")
        # Another applicable native rule must produce ambiguity, not first hit.
        double = run_parser(target, train, source=SOURCE, competing_rules=[rule(id_="synthetic.peer")])
        self.assertEqual(double["outcome"], "ambiguous_parser")
        self.assertEqual(double["residual"], train)

    def test_generic_non_syslog_template_and_literal_first_delimiter(self):
        generic = rule((("begin(", "id", "uint", 1), (")@", "host", "token", 1),
                        (":", "body", "words", 3)), suffix="", id_="generic.format")
        raw = "begin(23)@device-x:alpha  beta gamma"
        result = run_parser(generic, raw, source=SOURCE)
        self.assertEqual(result["captures"]["body"]["value"], "alpha  beta gamma")
        first_delimiter = run_parser(generic, "begin(23)@device:x:alpha beta gamma", source=SOURCE)
        self.assertEqual(first_delimiter["captures"]["host"]["value"], "device")
        self.assertEqual(first_delimiter["captures"]["body"]["value"], "x:alpha beta gamma")
        for bad in ["begin(a)@device-x:alpha beta gamma", raw + " extra", raw + " ",
                    raw.replace("alpha", "αlpha"),
                    raw.replace("alpha  beta", "alpha\tbeta")]:
            with self.subTest(bad=bad):
                result = run_parser(generic, bad, source=SOURCE)
                self.assertEqual(result["outcome"], "unknown_format")
                self.assertEqual(result["residual"], bad)

    def test_shape_no_new_fields_in_old_rules_and_no_arbitrary_ops(self):
        from ares_core.domains import baseline_rules
        base = baseline_rules().to_dict()["parsers"][0]
        old_digest = canonical_json(base)
        parser_shape(base)
        self.assertEqual(canonical_json(base), old_digest)
        mutations = [
            lambda r: r["template"]["parts"][0].update(mode="regex"),
            lambda r: r["template"]["parts"][0].update(words=2),
            lambda r: r["template"]["parts"][1].update(words=1),
            lambda r: r["template"]["parts"][2].update(literal=""),
            lambda r: r["template"]["parts"][2].update(literal=";"),
            lambda r: r["template"]["parts"][0].update(literal="\n"),
            lambda r: r["template"]["parts"][0].update(key="other"),
            lambda r: r["captures"][0].update(required=False),
            lambda r: r["discriminators"].update(foo="bar"),
            lambda r: r["template"].update(code="bad"),
        ]
        for mutate in mutations:
            r = rule(); mutate(r)
            with self.assertRaises(ValueError):
                parser_shape(r)
        with self.assertRaises(ValueError):
            parser_shape({**base, "template": {"parts": [], "suffix": ""}})

    def test_provider_wire_result_native_old_rules_unchanged(self):
        from ares_core.domains import baseline_rules, demo_rules
        for native in (rule(), baseline_rules().to_dict()["parsers"][0], demo_rules().to_dict()["parsers"][0]):
            wire = _script_rule(native, {"view": {"domain": "parser"}})
            ctx = {"domain": "parser", "rule_id": native["id"], "version": native["version"],
                   "source": native["source"], "capture_schema": native["capture_schema"], "upstream": None}
            self.assertEqual(_materialize(ctx, {"decision":{"kind":"candidate","rule":wire}})["rule"], native)
            self.assertEqual("template" in wire, native["codec"] == "literal-template")
        train, adaptive, blind = owner_suites()
        domain = ParserResearchDomain(demo_scope(), source=SOURCE, rule_id=rule()["id"],
                                      training=[train], controls=adaptive)
        try:
            tool = next(t for t in domain.descriptor.tools if t.tool_id == "parser.probe")
            self.assertIn("literal-template", tool.output.body["properties"]["format"]["enum"])
            self.assertNotIn(b"BLIND-ACL-NEVER-MODEL", canonical_json(domain.task_inputs))
        finally:
            domain.close()

    def test_f03_actual_capability_probe_inspect_author_run_and_finish(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from uuid import uuid4
        from ares_core.engine import AgentEngine
        from ares_core.engine_fixture import FixturePolicy, ScriptedGateway
        from ares_core.engine_types import Decision, Limits, ToolCall
        from ares_core.state import SQLiteStateStore
        train, controls, blind = owner_suites()
        uid = lambda: str(uuid4())
        with TemporaryDirectory() as tmp, SQLiteStateStore(Path(tmp)/"state.db") as db:
            scope = demo_scope()
            domain = ParserResearchDomain(scope, source=SOURCE, rule_id=rule()["id"],
                training=[train], controls=controls, synthetic_authorized=True)
            try:
                owner = db.session(scope, uid())
                policy = FixturePolicy(scope); policy.permissions |= domain.tool_permissions
                task = owner.create_task(uid(), owner_domain="parser", kind="research_parser",
                    operation_id=uid(), goal_criteria=domain.goal_criteria, input_refs=domain.task_inputs)
                tid, aid = task["task_id"], uid()
                task = owner.transition_task(tid,"READY",expected_revision=task["revision"],operation_id=uid())
                task = owner.start_attempt(tid,aid,expected_revision=task["revision"],operation_id=uid())
                def call(name, **args):
                    return Decision.tools(ToolCall("parser."+name,args))
                def draft(ctx):
                    domain.bind_proposal(ctx.task_id, ctx.step_id, 0, rule())
                    return call("draft", slot=0)
                g = ScriptedGateway([
                    call("probe", sample=0),
                    call("inspect_format", codec="literal-template"),
                    draft,
                    call("inspect_component", target="draft", slot=0, component="literal", index=0),
                    call("run",target="draft",slot=0,sample=0),
                    call("evaluate",target="draft",slot=0),
                    lambda c: Decision.finish(domain.candidate_for_slot(c.task_id,0))])
                report = AgentEngine(owner,domain,g,policy=policy,limits=Limits(max_model_calls=16,context_results=32,context_evidence=64)).run(
                    tid,aid,task["current_epoch"],max_steps=16)
                self.assertEqual(report.state,"SUCCEEDED")
                rows={x["tool_id"]:x["result_ref"] for x in g.contexts[-1].results if x["status"]=="success"}
                self.assertEqual(domain.model_summary(tid,rows["parser.probe"])["format"],"literal-template")
                self.assertTrue(domain.model_summary(tid,rows["parser.inspect_format"])["supported"])
                self.assertFalse(domain.model_summary(tid,rows["parser.inspect_format"])["optional_fields"])
                part=domain.model_material(tid,rows["parser.inspect_component"])["part"]
                self.assertEqual(part["path"],"template:pri")
                self.assertEqual(part["mode"],"uint")
                self.assertEqual(domain.model_summary(tid,rows["parser.run"])["outcome"],"unique_match")
                self.assertTrue(domain.model_summary(tid,rows["parser.evaluate"])["passed"])
                for ref in rows.values():
                    self.assertNotIn("BLIND-ACL-NEVER-MODEL",json.dumps(domain.model_material(tid,ref)))
            finally:
                domain.close()
