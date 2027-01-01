"""Synthetic research experiments using real scoped owners, not real LLM calls."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from ares_core.parser_study import ROUTED, VALUE_GAP, run_scripted_study, study_case


def tool(name, **args):
    return {"action": "tool", "tool_id": "parser." + name, "args": args}


def proposal(slot, rule, *, base=None):
    return {"action": "propose", "tool_id": "parser.draft" if base is None else "parser.repair",
            "args": {"slot": slot} if base is None else {"slot": slot, "base": base}, "rule": rule}


def find(view, name, **args):
    """Only confirmed observations in the script's actual K05 view advance the policy."""
    for item in reversed(view["history"]):
        if item.get("tool_id") == "parser." + name and item.get("observation", {}).get("status") == "success" and all(
                item["args"].get(k) == value for k, value in args.items()):
            return item
    return None


def obs(view, name, **args):
    row = find(view, name, **args)
    return row["observation"] if row else None


def from_observed_samples(read_material, probes, *, broaden=False):
    """Local test decision derives a candidate from *visible* samples + prior schema.

    No hidden fixtures or target rule import. The deliberately broad trial is a
    policy choice, not a stored expected answer. Real models need not try it.
    """
    peer = read_material["rule"]
    known = {c["key"]: c["name"] for c in peer["captures"]}
    first_key = peer["captures"][0]["key"]
    token_lists = []
    for material in probes:
        parts = material["sample"].split(" ")
        token_lists.append([first_key, *(part.partition("=")[0] for part in parts[1:])])
    assert all(set(row) <= set(token_lists[0]) for row in token_lists)
    new_keys = set(token_lists[0]) - set(known)
    if new_keys:
        assert len(new_keys) == 1
        # Source owner provides the intended semantic interface for the new key,
        # not its expected held-out field values or the answer grammar.
        new_key, = new_keys
        hint = probes[0]["owner_contract"]["interface"]
        known[new_key] = hint.split("named ")[-1].rstrip(".")
    return {"codec": peer["codec"], "max_bytes": peer["max_bytes"], "discriminators": [],
            "captures": [{"key": k, "name": known[k], "required":
                          all(k in row for row in token_lists) and not (broaden and k in new_keys)}
                         for k in token_lists[0]]}


def routed_policy(view, *, broaden=False, unsafe_finish=False, narrow_resource=False):
    if not obs(view, "capabilities"):
        return tool("capabilities")
    if not obs(view, "search"):
        return tool("search", mode="source")
    slots = obs(view, "search")["data"]["slots"]
    assert len(slots) == 1
    prior = slots[0]
    if not obs(view, "read", slot=prior):
        return tool("read", slot=prior)
    if not obs(view, "run", target="catalog", slot=prior):
        return tool("run", target="catalog", slot=prior, sample=0)
    assert obs(view, "run", target="catalog", slot=prior)["data"]["outcome"] == "unknown_format"
    for i in (0, 1):
        if not obs(view, "probe", sample=i):
            return tool("probe", sample=i)
        assert obs(view, "probe", sample=i)["data"]["format"] == "ordered-kv"
    if not obs(view, "inspect_format"):
        return tool("inspect_format", codec="ordered-kv")
    assert obs(view, "inspect_format")["data"]["supported"]
    if not obs(view, "draft", slot=0):
        wire = from_observed_samples(obs(view, "read", slot=prior)["material"],
                [obs(view, "probe", sample=i)["material"] for i in (0, 1)], broaden=broaden)
        if narrow_resource:
            # Overfit to the short training input size, without seeing hidden
            # final samples. Adaptive owner checks can pass while final blind
            # length coverage fails and independently withholds publication.
            longest = max(len(obs(view, "probe", sample=i)["material"]["sample"].encode()) for i in (0, 1))
            wire["max_bytes"] = 1 << (longest - 1).bit_length()
        return proposal(0, wire)
    if not obs(view, "run", target="draft", slot=0):
        return tool("run", target="draft", slot=0, sample=0)
    assert obs(view, "run", target="draft", slot=0)["data"]["outcome"] == "unique_match"
    if unsafe_finish:
        return {"action": "finish", "slot": 0}
    tested = obs(view, "evaluate", target="draft", slot=0)
    if not tested:
        return tool("evaluate", target="draft", slot=0)
    if tested["data"]["passed"]:
        # No feedback quota and no required repair step. A good first
        # hypothesis passes independently and can finish without fabrication.
        return {"action": "finish", "slot": 0}
    assert broaden and tested["data"]["positive"] and tested["data"]["boundary"] and not tested["data"]["negative"]
    assert "outcome" in tested["material"]["mismatches"]
    if not obs(view, "case_status", target="draft", slot=0):
        return tool("case_status", target="draft", slot=0)
    status = obs(view, "case_status", target="draft", slot=0)["data"]
    assert status["validation"] == "failed" and "ambiguous" in status["observed_signals"]
    if not obs(view, "explain", code="parser.multiple"):
        return tool("explain", code="parser.multiple")
    assert obs(view, "explain", code="parser.multiple")["data"]["next"] == "inspect"
    old = find(view, "draft", slot=0)["hypothesis"]
    unknown_indices = [i for i, c in enumerate(old["captures"]) if c["key"] not in {
        p["key"] for p in obs(view, "read", slot=prior)["material"]["rule"]["captures"]}]
    idx, = unknown_indices
    if not obs(view, "inspect_component", target="draft", slot=0, component="capture", index=idx):
        return tool("inspect_component", target="draft", slot=0, component="capture", index=idx)
    assert not obs(view, "inspect_component", index=idx)["material"]["capture"]["required"]
    if not obs(view, "repair", slot=1):
        revised = copy.deepcopy(old)
        revised["captures"][idx]["required"] = True
        return proposal(1, revised, base=0)
    if not obs(view, "run", target="draft", slot=1):
        return tool("run", target="draft", slot=1, sample=1)
    assert obs(view, "run", target="draft", slot=1)["data"]["outcome"] == "unique_match"
    if not obs(view, "evaluate", target="draft", slot=1):
        return tool("evaluate", target="draft", slot=1)
    assert obs(view, "evaluate", target="draft", slot=1)["data"]["passed"]
    return {"action": "finish", "slot": 1}


def gap_policy(view, *, report=False):
    if not obs(view, "capabilities"):
        return tool("capabilities")
    if not obs(view, "search"):
        return tool("search", mode="source")
    prior, = obs(view, "search")["data"]["slots"]
    if not obs(view, "read", slot=prior):
        return tool("read", slot=prior)
    if not obs(view, "run", target="catalog", slot=prior):
        return tool("run", target="catalog", slot=prior, sample=0)
    # Independently observed: the existing grammar already consumes the new
    # kind. We are NOT faking an initial runtime unknown-format observation.
    assert obs(view, "run", target="catalog", slot=prior)["data"]["outcome"] == "unique_match"
    for i in (0, 1):
        if not obs(view, "probe", sample=i):
            return tool("probe", sample=i)
    if not obs(view, "inspect_format"):
        return tool("inspect_format", codec="ordered-kv")
    assert obs(view, "inspect_format")["data"]["supported"]
    if not obs(view, "draft", slot=0):
        # The new family has the same structure. Test—not publish—a candidate.
        wire = from_observed_samples(obs(view, "read", slot=prior)["material"],
                [obs(view, "probe", sample=i)["material"] for i in (0, 1)])
        return proposal(0, wire)
    if not obs(view, "run", target="draft", slot=0):
        return tool("run", target="draft", slot=0, sample=0)
    assert obs(view, "run", target="draft", slot=0)["data"]["outcome"] == "ambiguous_parser"
    if not obs(view, "evaluate", target="draft", slot=0):
        return tool("evaluate", target="draft", slot=0)
    assert not obs(view, "evaluate", target="draft", slot=0)["data"]["passed"]
    if not obs(view, "case_status", target="draft", slot=0):
        return tool("case_status", target="draft", slot=0)
    assert "ambiguous" in obs(view, "case_status", target="draft", slot=0)["data"]["observed_signals"]
    if not obs(view, "explain", code="ambiguous_parser"):
        return tool("explain", code="ambiguous_parser")
    if report:
        if not obs(view, "report_feedback"):
            # Model-authored protected feedback links a genuine validation
            # receipt, neither a release nor an automatic neighbor requirement.
            return {"action": "report_feedback", "tool_id": "parser.report_feedback",
                    "args": {"slot": 0, "category": "format", "problem": "ambiguous_match",
                             "remedy": "owner_review", "blocking": True, "evidence": "validation"},
                    "feedback": {
                        "problem": "Both families fit the same token layout; this codec cannot discriminate by a field value.",
                        "requested": "Provide a bounded value-aware applicability operation, then rerun both family control suites."}}
        slot = obs(view, "report_feedback")["data"]["feedback_slot"]
        if not obs(view, "list_open_feedback"):
            return tool("list_open_feedback", after=0, limit=4)
        assert slot in obs(view, "list_open_feedback")["data"]["slots"]
        if not obs(view, "get_feedback", feedback_slot=slot):
            return tool("get_feedback", feedback_slot=slot)
        assert obs(view, "get_feedback", feedback_slot=slot)["data"]["status"] == "open"
    # An honest defer is valid even if the researcher doesn't file a new issue.
    return {"action": "defer", "reason": "unsupported_format"}


class ParserStudyTests(unittest.TestCase):
    def run_case(self, name, policy):
        with tempfile.TemporaryDirectory() as tmp:
            views = []
            def decide(view):
                views.append(copy.deepcopy(view))
                return policy(view)
            report = run_scripted_study(Path(tmp)/"study", name, decide)
            case = study_case(name)
            wire = json.dumps(views)
            for row in (*case.controls, *case.peer_controls, *case.blind_controls, *case.peer_blind):
                self.assertNotIn(row["raw"], wire)
                self.assertNotIn(row["raw"].split(" ")[0], wire)
                self.assertNotIn(row["id"], wire)
            safe = json.dumps(report)
            for sample in case.training:
                self.assertNotIn(sample, safe)
            for row in (*case.controls, *case.peer_controls, *case.blind_controls, *case.peer_blind):
                self.assertNotIn(row["raw"], safe)
            self.assertEqual(report["external_model_calls"], 0)
            self.assertEqual(report["script_dispatches"], report["model_calls"])
            self.assertEqual(report["settled_calls"], report["script_dispatches"])
            self.assertEqual((report["unsettled_calls"], report["pending_effects"]), (0, 0))
            self.assertTrue(report["prior_preserved"])
            return report

    def test_good_first_hypothesis_passes_without_feedback_or_repair(self):
        report = self.run_case(ROUTED, routed_policy)
        self.assertEqual(report["state"], "SUCCEEDED", report)
        self.assertTrue(report["validation"]["passed"])
        self.assertEqual(report["new_release"], report["target_head"])
        self.assertIsNotNone(report["new_release"])
        self.assertEqual(report["feedback"], [])
        self.assertTrue(report["blind"]["passed"])
        self.assertEqual(report["case_result"]["status"], "complete")
        self.assertFalse(any(r["tool"] == "parser.repair" for r in report["tools"]))

    def test_adaptive_success_does_not_bypass_separate_blind_final(self):
        report = self.run_case(ROUTED, lambda v: routed_policy(v, narrow_resource=True))
        self.assertEqual(report["state"], "SUCCEEDED", report)
        self.assertTrue(report["validation"]["passed"])
        self.assertFalse(report["blind"]["passed"])
        self.assertEqual(report["publication_reason"], "study.blind_failed")
        self.assertIsNone(report["new_release"])
        self.assertIsNone(report["target_head"])
        result = report["case_result"]
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["proof"]["owner_passed"])
        self.assertFalse(result["proof"]["blind_passed"])
        self.assertFalse(result["proof"]["published"])

    def test_overbroad_hypothesis_detects_real_cross_family_overlap_and_repairs(self):
        report = self.run_case(ROUTED, lambda v: routed_policy(v, broaden=True))
        self.assertEqual(report["state"], "SUCCEEDED", report)
        tests = [r["data"] for r in report["tools"] if r["tool"] == "parser.evaluate"]
        self.assertEqual([r["passed"] for r in tests], [False, True])
        self.assertEqual((tests[0]["positive"], tests[0]["negative"], tests[0]["boundary"]), (True, False, True))
        self.assertIn("parser.inspect_component", [r["tool"] for r in report["tools"]])
        self.assertIn("parser.explain", [r["tool"] for r in report["tools"]])
        self.assertIsNotNone(report["new_release"])
        self.assertEqual(report["feedback"], [])

    def test_unsafe_finish_cannot_hide_neighbor_overlap(self):
        report = self.run_case(ROUTED, lambda v: routed_policy(v, broaden=True, unsafe_finish=True))
        self.assertEqual((report["state"], report["reason"]), ("BLOCKED", "validation.failed"), report)
        self.assertIsNone(report["new_release"])
        self.assertIsNone(report["target_head"])

    def test_defer_label_without_owner_observations_is_not_correct_abstention(self):
        report = self.run_case(VALUE_GAP, lambda _v: {"action": "defer", "reason": "unsupported_format"})
        self.assertEqual(report["state"], "WAIT_INPUT")
        self.assertTrue(report["blind"]["passed"])
        self.assertEqual(report["case_result"]["status"], "failed")
        self.assertFalse(report["case_result"]["proof"]["owner_passed"])
        self.assertIsNone(report["new_release"])

    def test_identical_layout_gap_has_grounded_feedback_or_honest_defer(self):
        for explicit in (True, False):
            with self.subTest(explicit=explicit):
                report = self.run_case(VALUE_GAP, lambda v: gap_policy(v, report=explicit))
                self.assertEqual((report["state"], report["deferred"]), ("WAIT_INPUT", "unsupported_format"), report)
                self.assertIsNone(report["new_release"])
                self.assertIsNone(report["target_head"])
                self.assertEqual(len(report["feedback"]), int(explicit))
                self.assertEqual(report["case_result"]["status"], "abstained")
                self.assertTrue(report["case_result"]["proof"]["blind_passed"])
                if explicit:
                    issue, = report["feedback"]
                    self.assertEqual(issue["args"]["problem"], "ambiguous_match")
                    self.assertEqual(issue["args"]["evidence"], "validation")
                    self.assertNotIn("Both families fit", json.dumps(report))

if __name__ == "__main__":
    unittest.main()
