"""Independent synthetic controls for the generic ASA-style literal fixture.

Real public corpus verification is separate/private local operator work; this
committed test uses documentation IP ranges, not copied source logs.
"""
import hashlib
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from ares_core.asa106100_fixture import SOURCE, owner_rules, inspect_reference, declared_expected, declared_captures
from ares_core.compiler import compile_bundle
from ares_core.domains.rules import DomainError, normalization_field_shape, ref, TYPES
from ares_core.domains.pipeline import _transform, parse
from ares_core.downstream_checks import check_catalog, candidate_view, candidate_diagnostics
from ares_core.fixture_ingress import FixtureIngress, FixtureApproval
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand


def uid(): return str(uuid4())


def facts(**changes):
    # Explicit synthetic owner facts, independent of candidate execution.
    return {"pri":"132","event_time_local":"Feb 12 2023 13:00:30","host":"192.0.2.200","severity":"4",
            "acl":"fixture-acl","action":"denied","protocol":"tcp","src_zone":"outside","src_ip":"192.0.2.1",
            "src_port":"14015","dst_zone":"dmz","dst_ip":"198.51.100.2","dst_port":"22",
            "hit_count":"1","hit_status":"first hit","hash1":"0x1234abcd","hash2":"0x0",**changes}


def raw(f):
    # Independently specified fixture grammar; not a parser/template render.
    return ("<{pri}>{event_time_local} {host} : %ASA-{severity}-106100: access-list {acl} {action} {protocol} "
            "{src_zone}/{src_ip}({src_port}) -> {dst_zone}/{dst_ip}({dst_port}) hit-cnt {hit_count} {hit_status} "
            "[{hash1}, {hash2}]").format(**f)


def suite(scope):
    f=facts()
    b=facts(event_time_local="Feb  9 2024 00:00:00",host="fw01-P/Internet",src_ip="203.0.113.3",
            src_port="65535",dst_port="0",hit_count="9007199254740991",hash2="0x00000000")
    rows=[("positive","positive",raw(f),declared_expected(f,"2023-02-12T13:00:30Z")),
          ("limits","boundary",raw(b),declared_expected(b,"2024-02-09T00:00:00Z")),
          ("other-message","negative",raw(f).replace("-106100:","-106023:"),{"outcome":"unknown_format","diagnostics":["parser.no_match"]}),
          ("invalid-port","negative",raw(facts(src_port="65536")),{"outcome":"normalization_error","diagnostics":["normalization.source_port.range"]}),
          ("invalid-timestamp","negative",raw(facts(event_time_local="Feb 30 2023 13:00:30")),
             {"outcome":"normalization_error","diagnostics":["normalization.event_time.invalid"]}),
          ("no-protocol-contract","negative",raw(facts(protocol="sctp")),{"outcome":"normalization_error","diagnostics":["normalization.protocol.unknown_enum"]}),
          ("other-class","negative",raw(facts(action="permitted")),{"outcome":"taxonomy_error","diagnostics":["taxonomy.no_class"]})]
    return [{"id":name,"category":cat,"raw":text,"scope":scope,"source":SOURCE,"observation_id":uid(),"expected":expected}
            for name,cat,text,expected in rows]


class NormalizationOperationTests(unittest.TestCase):
    def test_fixed_offset_context_and_bounds(self):
        def transform(value,op,mapping=None):
            return _transform(value,{"operation":op,"mapping":mapping or {}})
        self.assertEqual(transform("Feb  9 2024 00:15:00","syslog-year-timestamp",{"offset":"+05:30"}),
                         ("2024-02-08T18:45:00Z",None))
        self.assertEqual(transform("Feb 29 2024 23:40:00","syslog-year-timestamp",{"offset":"-02:00"}),
                         ("2024-03-01T01:40:00Z",None))
        for stamp,reason in (("Feb 29 2023 00:00:00","invalid"),("January 1 2023 00:00:00","timestamp_context_or_format"),
                             ("Jan 1 0001 00:00:00","invalid"),("Jan 2 2023 23:59:60","invalid"),
                             ("Jan\t2 2023 00:00:00","timestamp_context_or_format")):
            self.assertEqual(transform(stamp,"syslog-year-timestamp",{"offset":"+01:00"}),(None,reason))
        self.assertEqual(transform("Feb 12 2023 13:00:30","syslog-year-timestamp"),
                         (None,"timestamp_context_or_format"))
        for offset in ("-00:00","+24:00","+00:60","Z","Europe/London",None):
            with self.subTest(offset=offset),self.assertRaises(DomainError):
                normalization_field_shape({"name":"event_time","capture":"ts","operation":"syslog-year-timestamp",
                    "required":True,"unit":None,"mapping":{"offset":offset}})
        for value,result in [("0",(0,None)),("65535",(65535,None)),("65536",(None,"range")),
                             ("01",(None,"invalid")),("-1",(None,"range")),("abc",(None,"invalid"))]:
            self.assertEqual(transform(value,"uint-port"),result)
        self.assertEqual(transform("9007199254740991","uint-count"),(9007199254740991,None))
        self.assertEqual(transform("9007199254740992","uint-count"),(None,"range"))

    def test_owner_operation_pin_in_k04_not_inferred(self):
        data=owner_rules("+00:00").to_dict();p=data["parsers"][0];n=data["normalizers"][0]
        fields=[{**{k:f[k] for k in ("name","capture","unit","required","operation","mapping")},
                 "type":TYPES[f["operation"]]} for f in n["fields"]]
        docs=[{"ref":{"domain":"normalization","kind":"capability","version":"1.0.0"},
               "content":{"format":"ares.research.capability/1.0.0","family":"capabilities","fields":fields}},
              {"ref":{"domain":"normalization","kind":"dictionary","version":"1.0.0"},
               "content":{"format":"ares.research.dictionary/1.0.0","family":"enum","field":"action","mapping":{"denied":"deny","permitted":"allow"}}}]
        cat=check_catalog("normalization",docs)
        candidate_view("normalization",n,p,p,cat)
        wrong=deepcopy(n);wrong["fields"][0]["mapping"]["offset"]="+02:00"
        with self.assertRaises(DomainError): candidate_view("normalization",wrong,p,p,cat)
        self.assertIn("candidate.dictionary",{x["code"] for x in candidate_diagnostics("normalization",wrong,p,cat)})
        wrong=deepcopy(n);next(f for f in wrong["fields"] if f["name"]=="source_port")["operation"]="uint-count"
        with self.assertRaises(DomainError): candidate_view("normalization",wrong,p,p,cat)
        self.assertIn("candidate.operation",{x["code"] for x in candidate_diagnostics("normalization",wrong,p,cat)})
        unpinned=deepcopy(docs)
        for f in unpinned[0]["content"]["fields"]:
            if f["name"]=="event_time":del f["operation"],f["mapping"]
        with self.assertRaises(DomainError):candidate_view("normalization",n,p,p,check_catalog("normalization",unpinned))

    def test_missing_source_time_produces_no_event(self):
        scope={k:uid() for k in ("installation_id","tenant_id","environment_id")}
        f=facts()
        r=inspect_reference(raw(f),scope,uid(),source_offset=None)
        self.assertEqual(r["parser"]["captures"],declared_captures(f))
        self.assertEqual(r["normalization"]["outcome"],"normalization_error")
        self.assertEqual(r["normalization"]["diagnostics"],["normalization.event_time.timestamp_context_or_format"])
        self.assertEqual(r["normalization"]["values"]["source_port"]["value"],14015)
        self.assertIsNone(r["complete"]["event"])
        with self.assertRaises(DomainError):
            compile_bundle(owner_rules(None),suite(scope))


@unittest.skipUnless(runtime_binary(),"actual Rust Runtime required")
class NativeAsaFixtureTests(unittest.TestCase):
    def test_actual_rust_admission_and_exact_ingress_provenance(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"stand";inputs=Path(tmp)/"input";inputs.mkdir()
            with RuntimeStand.create(root,SOURCE,demo_profile=True) as stand:
                cases=suite(stand.scope)
                rules=owner_rules("+00:00")
                pin=stand.admit_native(rules,cases)
                self.assertIsNone(stand.active_pin())
                stand.activate_native(pin["bundle_id"],None,uid())
                # An input absent from gate controls is deliberately different.
                unseen=facts(event_time_local="Mar 13 2023 18:14:39",host="router-a/segment",
                             src_ip="203.0.113.7",src_port="43637",dst_ip="198.51.100.19",dst_port="1853",hit_count="3")
                body=raw(unseen).encode()+b"\n";(inputs/"test.log").write_bytes(body)
                ingress=FixtureIngress(root/"fixture-uploads.db",inputs,stand.flow,scope=stand.scope,source=SOURCE,operator_id=stand.operator_id)
                receipt=ingress.ingest_file(FixtureApproval(stand.scope,SOURCE,uid(),stand.operator_id,
                    hashlib.sha256(body).hexdigest(),"synthetic_fixture",True,4096,1),"test.log")
                item=receipt["rows"][0];self.assertEqual(item["outcome"],"complete")
                self.assertEqual(item["availability"],"released_complete")
                ev=stand.flow.history(stand.scope,item["observation_id"])[0]["event"]
                wanted=declared_expected(unseen,"2023-03-13T18:14:39Z")
                self.assertEqual(ev["core"],wanted["core"]);self.assertEqual(ev["modules"],wanted["modules"])
                data=rules.to_dict()
                for k,group in (("parser","parsers"),("normalization","normalizers"),("taxonomy","taxonomies")):
                    self.assertEqual(ev[k],ref(data[group][0]))
                lineage=ev["lineage"]
                self.assertEqual(lineage["core.event_time"]["operation"],"syslog-year-timestamp")
                self.assertEqual(lineage["core.event_time"]["path"],"template:event_time_local")
                self.assertEqual(lineage["core.subject"]["capture"],"src_ip")
                self.assertEqual(lineage["core.object"]["capture"],"dst_ip")
                self.assertEqual(lineage["module.source_port"]["operation"],"uint-port")
                self.assertEqual(lineage["module.destination_port"]["path"],"template:dst_port")
                for entry in lineage.values():
                    self.assertEqual(entry["parser"],ev["parser"]);self.assertEqual(entry["normalization"],ev["normalization"])
                    self.assertEqual(entry["taxonomy"],ev["taxonomy"])
                self.assertEqual(stand.status()["model_calls_added_by_command"],0)
                self.assertEqual(stand.status()["runtime"]["retained_count"],0)
                op=uid();out=stand.export(op)
                self.assertEqual(out["status"],"confirmed")
