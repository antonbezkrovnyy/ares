"""Bounded, deterministic diagnostics for downstream research: no network or LLM."""
import json
import unittest
from copy import deepcopy
from types import SimpleNamespace

from ares_core.domains import demo_rules
from ares_core.domains.rules import DomainError
from ares_core.downstream_checks import (
    CANDIDATE_DIAGNOSTIC_CODES, CONTROL_DIAGNOSTIC_CODES, MAX_CANDIDATE_DIAGNOSTICS,
    candidate_diagnostics, candidate_view, catalog_visible_fields, control_mismatch_codes,
)
from ares_core.downstream_examples import document_catalog, document_rule


class DownstreamDiagnostics(unittest.TestCase):
    def setUp(self):
        self.parser = demo_rules().to_dict()["parsers"][0]
        self.catalogs = {
            owner: {d["content"]["family"]: d["content"] for d in document_catalog() if d["domain"] == owner}
            for owner in ("normalization", "taxonomy")
        }
        self.normalization = self.rule("normalization", self.parser)
        self.taxonomy = self.rule("taxonomy", self.normalization)

    def rule(self, owner, upstream):
        d = SimpleNamespace(descriptor=SimpleNamespace(domain_id=owner),
                            rule_id="diagnostics." + owner, version="1.0.0")
        return document_rule(d, inspect={"source_rule": upstream, "training": [True]},
                             catalog={"contracts": self.catalogs[owner]})

    def diagnostic(self, owner, rule, visible=True):
        upstream = self.parser if owner == "normalization" else self.normalization
        cat = self.catalogs[owner]
        return candidate_diagnostics(owner, rule, upstream, cat,
            visible_fields=catalog_visible_fields(owner, cat) if visible else ())

    def blocked(self, owner, rule):
        up = self.parser if owner == "normalization" else self.normalization
        with self.assertRaises(DomainError):
            candidate_view(owner, rule, up, self.parser, self.catalogs[owner])

    def test_correct_candidates_have_no_diagnostics_and_pass_existing_gate(self):
        for owner, rule, upstream in [
                ("normalization", self.normalization, self.parser),
                ("taxonomy", self.taxonomy, self.normalization)]:
            self.assertEqual(self.diagnostic(owner, rule), [])
            self.assertIsNotNone(candidate_view(owner, rule, upstream, self.parser, self.catalogs[owner]))

    def test_normalization_failure_points_to_only_known_catalog_fields(self):
        rule = deepcopy(self.normalization)
        fields = {f["name"]: f for f in rule["fields"]}
        fields["size_bytes"].update(capture="INVENTED_CAPTURE_SECRET", operation="nonempty-string",
                                    unit=None, required=False)
        fields["action"]["mapping"] = {"UNKNOWN_KEY": "FAKE_VALUE"}
        fields["document"]["name"] = "INVENTED_FIELD_SECRET"
        self.blocked("normalization", rule)
        result = self.diagnostic("normalization", rule)
        for code, field in (("candidate.field_missing","document"), ("candidate.capture","size_bytes"),
                            ("candidate.type","size_bytes"), ("candidate.unit","size_bytes"),
                            ("candidate.required","size_bytes"), ("candidate.dictionary","action")):
            self.assertIn({"code":code, "field":field}, result)
        self.assertIn({"code":"candidate.field_extra"}, result)
        wire = json.dumps(result)
        for marker in ("INVENTED_FIELD", "INVENTED_CAPTURE", "UNKNOWN_KEY", "FAKE_VALUE"):
            self.assertNotIn(marker, wire)
        hidden = self.diagnostic("normalization", rule, visible=False)
        self.assertTrue(hidden)
        self.assertTrue(all(set(d) == {"code"} for d in hidden))

    def test_taxonomy_class_condition_roles_module_binding_diagnostics(self):
        rule = deepcopy(self.taxonomy)
        rule["class_id"] = "BAD_CLASS"
        rule["condition"]["field"] = "BAD_CONDITION"
        rule["condition"]["equals"] = "BAD_VALUE"
        rule["core"]["subject"] = "BAD_ROLE"
        rule["module"]["id"] = "BAD_MODULE"
        rule["module"]["fields"][0].update(field="BAD_FIELD", type="string", unit=None, required=False)
        self.blocked("taxonomy", rule)
        result = self.diagnostic("taxonomy", rule)
        expected = [
            {"code":"candidate.class"}, {"code":"candidate.condition","field":"action"},
            {"code":"candidate.roles","field":"actor"}, {"code":"candidate.module"},
            {"code":"candidate.module_field","field":"size"}, {"code":"candidate.type","field":"size"},
            {"code":"candidate.unit","field":"size"}, {"code":"candidate.required","field":"size"},
        ]
        for item in expected:
            self.assertIn(item, result)
        self.assertNotIn("BAD_", json.dumps(result))
        self.assertTrue(all(d["code"] in CANDIDATE_DIAGNOSTIC_CODES for d in result))

    def test_visibility_intersection_and_malformed_input_fail_closed(self):
        rule = deepcopy(self.normalization)
        rule["fields"][-1].update(operation="nonempty-string",unit=None)
        diagnostics = candidate_diagnostics("normalization", rule, self.parser,
            self.catalogs["normalization"], visible_fields=("size_bytes","FAKE_PRIVATE"))
        self.assertIn({"code":"candidate.type","field":"size_bytes"}, diagnostics)
        self.assertEqual(candidate_diagnostics("normalization", {"secret": "DO_NOT_ECHO"}, self.parser,
                                              self.catalogs["normalization"]),
                         [{"code":"candidate.invalid_contract"}])
        self.assertNotIn("DO_NOT_ECHO", json.dumps(candidate_diagnostics(
            "normalization", {"fields": [{"name": "DO_NOT_ECHO"}]}, self.parser, self.catalogs["normalization"])))
        # Bound output even when every draft field is wrong. The extra names aren't emitted.
        cat = deepcopy(self.catalogs["normalization"])
        cat["capabilities"]["fields"] = [
            {"name": f"field-{n}", "type":"integer", "unit":"bytes", "required": True, "capture":"bytes"}
            for n in range(32)
        ]
        cat["enum"]["field"] = "field-0"
        draft = deepcopy(rule)
        draft["fields"] = [{"name": f"field-{n}", "capture":"other", "operation":"enum",
                            "unit":None, "required":False, "mapping":{"X":"x"}} for n in range(32)]
        many = candidate_diagnostics("normalization", draft, self.parser, cat,
                                     visible_fields=catalog_visible_fields("normalization",cat))
        self.assertEqual(len(many), MAX_CANDIDATE_DIAGNOSTICS)

    def test_heldout_normalization_mismatches_do_not_disclose_ids_fields_or_values(self):
        field = "HELD_OUT_PRIVATE_FIELD"
        expected = {"outcome":"normalized","diagnostics":[],
                    "fields":{field: {"type":"integer","unit":"bytes","value":1,
                                     "capture":"HELD_OUT_CAPTURE","operation":"uint-bytes"},
                              "EXPECTED_ONLY":{"value":"HELD_OUT_EXPECTED_VALUE"}}}
        actual = {"outcome":"normalized","diagnostics":["PRIVATE_DIAGNOSTIC_RAW"],
                  "fields":{field: {"type":"string","unit":None,"value":True,
                                   "capture":"PRIVATE_PROVENANCE_VALUE","operation":"enum"}}}
        result = control_mismatch_codes("normalization", actual, expected)
        self.assertEqual(set(result), {"control.diagnostics", "control.field_set", "control.type_unit",
                                      "control.canonical_value", "control.provenance"})
        self.assertTrue(set(result)<=CONTROL_DIAGNOSTIC_CODES)
        for marker in ("HELD_OUT", "PRIVATE_", "EXPECTED_ONLY", field):
            self.assertNotIn(marker,json.dumps(result))
        self.assertEqual(control_mismatch_codes("normalization",expected,expected),[])
        self.assertEqual(control_mismatch_codes("normalization",
            {"outcome":"normalization_error","diagnostics":[]},expected),["control.outcome"])

    def test_heldout_taxonomy_mismatches_are_aggregate_codes_only(self):
        expected = {"outcome":"classified", "diagnostics":[], "class_version":"1.0.0",
                    "core":{"class":"PRIVATE_CLASS", "object":"PRIVATE_OBJECT"},
                    "module":{"id":"PRIVATE_MODULE","version":"1.0.0","fields":{"SECRET_FIELD":"SECRET_VALUE"}},
                    "sources":{"SECRET_FIELD":"PRIVATE_SOURCE"}}
        actual = deepcopy(expected)
        actual["class_version"]="2.0.0"
        actual["core"].update({"class":"WRONG","object":"DIFFERENT"})
        actual["module"]["id"]="wrong"
        actual["module"]["fields"]["SECRET_FIELD"]=None
        actual["sources"]["SECRET_FIELD"]="wrong"
        result=control_mismatch_codes("taxonomy",actual,expected)
        self.assertEqual(set(result),{"control.class","control.module","control.canonical_value","control.provenance"})
        self.assertTrue(set(result)<=CONTROL_DIAGNOSTIC_CODES)
        self.assertNotIn("PRIVATE_",json.dumps(result))
        self.assertNotIn("SECRET_",json.dumps(result))
        self.assertEqual(control_mismatch_codes("taxonomy",{},expected),["control.diagnostics","control.outcome"])
        self.assertEqual(control_mismatch_codes("taxonomy",{"a":7},{"a":9}),["control.projection_mismatch"])


if __name__ == "__main__":
    unittest.main()
