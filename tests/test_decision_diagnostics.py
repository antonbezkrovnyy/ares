"""Real localhost HTTP, F02/F03/F04/K05 and encrypted diagnostic artifacts."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ares_core.contracts import canonical_json, load_json
from ares_core.decision_diagnostics import checked_diagnostic, diagnostic
from ares_core.research_trace import (OWNER_FILE, PUBLIC_FILE, ResearchTrace,
                                      decrypt_owner, public_projection)
from test_research_gateway import Harness, Peer, KEY, proposal, response, tool

MARKER = "untrusted-secret-shaped-example-never-retain"


def malformed_json(_):
    reply = response({})
    reply["choices"][0]["message"]["content"] = "{" + MARKER
    return reply


def bad_args(_):
    return response(tool("probe",sample=MARKER))


def bad_wire(_):
    r=proposal(True); r["captures"][0]["required"]=MARKER
    return response({"action":"propose","tool_id":"parser.draft","args":{"slot":0},"rule":r})


def bad_material(_):
    r=proposal(True);r["discriminators"]=[{"key":"x","value":MARKER},{"key":"x","value":"other"}]
    return response({"action":"propose","tool_id":"parser.draft","args":{"slot":0},"rule":r})


def unknown(_):
    r=malformed_json(_);del r["usage"];return r


class Diagnostics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        pub=cls.key.public_key()
        cls.pem=pub.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.pin=hashlib.sha256(pub.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

    def test_settled_distinct_diagnostics_private_path_public_codes_and_history(self):
        cases=[
            (malformed_json, "response","invalid_json",["choices","$item","message","content"]),
            (bad_args,"tool_arguments","invalid_type",["decision","args","sample"]),
            (bad_wire,"decision_schema","invalid_type",["decision","rule","captures","$item","required"]),
            (bad_material,"proposal_materialize","constraint_rejected",["decision","rule"]),
            (lambda _:response({"action":"tool","tool_id":MARKER,"args":{}}),
                "decision_schema","unsupported_call",["decision","tool_id"]),
            (lambda _:response(tool("probe",sample=0,**{MARKER:True})),
                "tool_arguments","unexpected_field",["decision","args"]),
        ]
        for answer,stage,category,path in cases:
            with self.subTest(stage=stage,category=category), tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}):
                root=Path(tmp);p=Peer(lambda view: answer(view) if not view["history"] else response({"action":"defer","reason":"insufficient_information"}));h=Harness(root,peer=p)
                try:
                    trace=ResearchTrace(root,synthetic_authorized=True,public_key=self.pem,fingerprint=self.pin)
                    end=h.run()
                    entry=min(h.calls(),key=lambda c:h.store._row(c["call_id"])["n"])
                    self.assertEqual(entry["state"],"settled")
                    self.assertEqual(entry["actual_cost"]["amount"],"0.000115")
                    _,stored=h.store._settled(entry,h.adm["task_ref"],h.route)
                    d={"stage":stage,"category":category,"path":path}
                    self.assertEqual(stored,{"action":"invalid","reason":"proposal.invalid_output","diagnostic":d})
                    self.assertEqual(end.tool_calls,0)
                    self.assertEqual(len(p.views),2)
                    self.assertEqual(p.views[1]["history"][-1]["diagnostic"],d)
                    trace.capture(h.session,h.store,h.domain,h.adm["task_ref"],h.route,h.wf,h.gateway)
                    pub=load_json((root/PUBLIC_FILE).read_bytes())
                    row=pub["tasks"][0]["turns"][0]
                    self.assertEqual(row["decision_diagnostic"],{"stage":stage,"category":category})
                    self.assertEqual(pub["tasks"][0]["analysis"]["decision_failures"],
                                     [{"sequence":1,"stage":stage,"category":category}])
                    self.assertEqual(row["receipt"],"not_applicable")
                    self.assertNotIn("tool_id",row["decision"])
                    self.assertNotIn("invocation_id",row)
                    self.assertNotIn("path",row["decision_diagnostic"])
                    self.assertEqual(public_projection(pub),pub)
                    private=decrypt_owner(load_json((root/OWNER_FILE).read_bytes()),pub,self.key,self.pin)
                    self.assertEqual(private["owner_diagnostics"][0]["detail"]["decision_diagnostic"],d)
                    self.assertEqual(private["explicit_feedback"],[])
                    for data in (pub,private,stored,p.views[1]):
                        self.assertNotIn(MARKER.encode(),canonical_json(data))
                    for file in ("model-private.sqlite","f02.sqlite"):
                        with sqlite3.connect(root/file) as db:
                            self.assertNotIn(MARKER,"\n".join(db.iterdump()))
                finally:
                    h.close();p.close()

    def test_study_trace_actual_wire_failure_in_live_study_shape(self):
        from uuid import uuid4
        from ares_core.study_trace import (StudyTrace, decrypt_study_owner,
                                           validate_public_study_trace)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}):
            root=Path(tmp);p=Peer(lambda v:bad_args(v) if not v["history"] else
                                response({"action":"defer","reason":"insufficient_information"}))
            h=Harness(root,peer=p)
            try:
                trace=StudyTrace(root,"parser.value_dispatch_gap",run_id=str(uuid4()),case_id=str(uuid4()),
                    manifest_digest="a"*64,synthetic_authorized=True,public_key=self.pem,fingerprint=self.pin)
                end=h.run(); self.assertEqual(end.tool_calls,0)
                trace.capture(h.session,h.store,h.domain,h.adm["task_ref"],h.route,h.wf,h.gateway)
                public=load_json((root/PUBLIC_FILE).read_bytes())
                self.assertEqual(validate_public_study_trace(public),public)
                self.assertEqual(public["tasks"][0]["analysis"]["decision_failures"],
                    [{"sequence":1,"stage":"tool_arguments","category":"invalid_type"}])
                row=public["tasks"][0]["turns"][0]
                self.assertEqual(row["decision_diagnostic"],{"stage":"tool_arguments","category":"invalid_type"})
                self.assertNotIn("path",row["decision_diagnostic"])
                owner=decrypt_study_owner(load_json((root/OWNER_FILE).read_bytes()),public,self.key,self.pin)
                self.assertEqual(owner["owner_diagnostics"][0]["detail"]["decision_diagnostic"],
                    {"stage":"tool_arguments","category":"invalid_type","path":["decision","args","sample"]})
                self.assertNotIn(MARKER.encode(),canonical_json(owner))
                self.assertNotIn(MARKER.encode(),canonical_json(public))
            finally:
                h.close();p.close()

    def test_unknown_usage_never_decision_diagnostic_or_resend(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{"ARES_K05_TEST_ONLY":KEY}):
            root=Path(tmp);p=Peer(unknown);h=Harness(root,peer=p)
            try:
                trace=ResearchTrace(root,synthetic_authorized=True,public_key=self.pem,fingerprint=self.pin)
                end=h.run()
                self.assertEqual(end.reason_code,"effect.unknown")
                self.assertEqual(h.calls()[0]["state"],"unknown")
                h.wf.reconcile(h.tid)
                trace.capture(h.session,h.store,h.domain,h.adm["task_ref"],h.route,h.wf,h.gateway)
                pub=load_json((root/PUBLIC_FILE).read_bytes())
                row=pub["tasks"][0]["turns"][0]
                self.assertNotIn("decision_diagnostic",row)
                self.assertNotIn("actual_cost",row)
                private=decrypt_owner(load_json((root/OWNER_FILE).read_bytes()),pub,self.key,self.pin)
                # No rejected model decision exists without trusted usage.
                # The new transport diagnostic is only the observed missing usage;
                # it remains UNKNOWN, without result or authoritative accounting.
                self.assertEqual(row["transport_provenance"],{"handoff":"possible","category":"usage_missing"})
                self.assertEqual(private["owner_diagnostics"][0]["detail"],
                    {"transport_provenance":{"stage":"accounting","handoff":"possible","category":"usage_missing"}})
                self.assertEqual(private["explicit_feedback"],[])
                self.assertEqual(len(p.views),1)
            finally:
                h.close();p.close()

    def test_public_marker_is_conditional_and_path_never_projected(self):
        from uuid import uuid4
        base={"state":"settled","receipt":"not_applicable","decision":{"action":"invalid","reason":"proposal.invalid_output",
                "diagnostic":diagnostic("tool_arguments","invalid_type",["decision","args","sample"])},
              "call_id":str(uuid4()),"decision_digest":"sha256:"+"a"*64,
              "decision_diagnostic":{"stage":"tool_arguments","category":"invalid_type"}}
        # Rejected path cannot be passed as a freeform string or unknown field.
        self.assertIsNone(checked_diagnostic({"stage":"response","category":"invalid_type","path":[MARKER]}))
        self.assertEqual(diagnostic("response","invalid_type",[MARKER]),{"stage":"response","category":"invalid_type","path":["$field"]})
        for patch_row in ({"state":"unknown"},{"receipt":"rejected"},{"invocation_id":str(uuid4())},
                {"decision":{"action":"tool"}},{"decision_diagnostic":{"stage":"response","category":"invalid_type","path":[MARKER]}},
                {"decision_diagnostic":{"stage":MARKER,"category":"invalid_type"}}):
            with self.subTest(row=patch_row):
                row=public_projection({"run":{"status":"stopped"},"tasks":[{"domain":"parser","turns":[{**base,**patch_row}]}]})["tasks"][0]["turns"][0]
                self.assertNotIn("decision_diagnostic",row)
                self.assertNotIn(MARKER.encode(),canonical_json(row))

if __name__ == "__main__":
    unittest.main()
