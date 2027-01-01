"""F01: schema/identity layer only. No claims about DB, runtime or delivery."""
import copy
import json
from pathlib import Path
import unittest

from ares_core.contracts import (
    ContractError, EntityRef, MessageEnvelope, Observation, Principal, ResearchRequest, Scope,
    canonical_json, check_reference, command_fingerprint, content_digest, contract_digest,
    digest_bytes, envelope_digest, file_delivery_key, load_json, safe_error, same_file_delivery,
    schema_document, validate_contract, validate_envelope, validate_research_request,
)
from ares_core.contracts_schema import ERRORS, MESSAGES, MAX_INT

HERE = Path(__file__).resolve().parents[1] / "schemas" / "f01"
F = load_json((HERE / "fixtures" / "contract-vectors.json").read_bytes())
X = F["examples"]


class ContractCase(unittest.TestCase):
    def bad(self, call, *args, code="schema.invalid", **kw):
        with self.assertRaises(ContractError) as caught:
            call(*args, **kw)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def base(self):
        return copy.deepcopy(X["research.create"])


class SerializationTests(ContractCase):
    def test_literal_cross_language_byte_and_standard_hash_vectors(self):
        for v in F["canonical_vectors"]:
            with self.subTest(v["name"]):
                self.assertEqual(canonical_json(v["value"]).hex(), v["expected_utf8_hex"])
                self.assertEqual(content_digest(v["value"]), v["sha256"])
                self.assertEqual(digest_bytes(bytes.fromhex(v["expected_utf8_hex"])), v["sha256"])
        self.assertEqual(digest_bytes(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertNotEqual(digest_bytes(b"abc"), content_digest("abc"))
        self.assertNotEqual(content_digest("é"), content_digest("e\u0301"))

    def test_strict_json_ingress_duplicate_keys_depth_and_utf8(self):
        for raw in [*F["invalid_json_texts"], b"\xff", b'"\xed\xa0\x80"', "[" * 70 + "]" * 70, "0 1", ""]:
            with self.subTest(text_length=len(raw)):
                self.bad(load_json, raw)
        self.assertEqual(load_json('{"text":"\\ud83d\\ude00"}'), {"text":"😀"})
        self.assertEqual(load_json("-0"), 0)
        self.assertEqual(canonical_json(load_json("-0")), b"0")

    def test_native_values_reject_unsafe_numbers_cycles_and_non_wire_types(self):
        circular = []
        circular.append(circular)
        for v in ({1:"one"}, 1.0, float("nan"), float("inf"), b"x", (1,), MAX_INT+1,
                  -MAX_INT-1, {"text":"\ud800"}, {"\udfff":0}, circular):
            self.bad(canonical_json, v)
        self.assertEqual(load_json(canonical_json({"z":[False,True,None]})), {"z":[False,True,None]})

    def test_uuid_timestamp_semver_amount_and_limits(self):
        i=X["Principal"]["principal_id"]
        for bad in [i.replace("-4000-","-1000-"),i.replace("-8000-","-0000-"),
                    i[:-1]+"A",i+"\n",i.replace("-",""),None]:
            self.bad(validate_contract, "ID", bad)
        validate_contract("Timestamp", "2024-02-29T23:59:59.123456Z")
        for bad in ["2025-02-29T00:00:00.000000Z","2024-12-31T24:00:00.000000Z",
                    "2024-12-31T10:00:00Z","2024-12-31T10:00:00.000000+00:00"]:
            self.bad(validate_contract, "Timestamp", bad)
        for bad in [False,True,0,-1,MAX_INT+1,1.0]:
            self.bad(validate_contract, "Revision", bad)
        self.assertEqual(validate_contract("Revision", MAX_INT), MAX_INT)
        self.assertEqual(validate_contract("Count", 0), 0)
        for bad in ["v1.0.0","01.0.0","1.0","1.0.1-beta"]:
            self.bad(validate_contract, "SchemaVersion", bad)
        for bad in ["1e-3", "00.01", 0.02, "-1"]:
            self.bad(validate_contract, "Money", dict(currency="USD",amount=bad))
        self.bad(validate_contract, "Money", dict(currency="usd",amount="1"))
        self.assertEqual(validate_contract("Money", X["Money"])["amount"], "0.050")


class WireSchemaTests(ContractCase):
    def test_export_is_synchronized_all_shared_examples_pass(self):
        self.assertEqual(schema_document(), json.loads((HERE/"contracts.schema.json").read_text()))
        for name, value in X.items():
            with self.subTest(name):
                self.assertEqual(validate_contract("MessageEnvelope" if "." in name else name, value),value)

    def test_export_with_independent_draft_2020_12_validator(self):
        try:
            from jsonschema import Draft202012Validator as Validator, FormatChecker
        except ImportError:
            self.skipTest("optional independent structural validator not installed")
        schema=schema_document()
        Validator.check_schema(schema)
        for name, v in X.items():
            n = "MessageEnvelope" if "." in name else name
            with self.subTest(name):
                Validator({**schema,"$ref":"#/$defs/"+n},format_checker=FormatChecker()).validate(v)
        validator=Validator(schema)
        malformed=self.base()
        malformed["payload"]["data"]["raw_body"]="not allowed"
        self.assertFalse(validator.is_valid(malformed))
        malformed=self.base()
        malformed["expected_revision"]=2
        self.assertFalse(validator.is_valid(malformed))

    def test_absent_optional_is_not_null_and_extra_fields_are_rejected(self):
        e=self.base()
        self.assertNotIn("causation_id", validate_envelope(e))
        for mutate in (
            lambda e:e.update(causation_id=None),
            lambda e:e["payload"]["data"].update(source_format_hint=None),
            lambda e:e["payload"]["data"].update(secret_prompt="secret-marker"),
            lambda e:e["subject"].update(secret="secret-marker"),
            lambda e:e.update(secret_field="secret-marker"),
        ):
            v=self.base()
            mutate(v)
            err=self.bad(validate_envelope, v)
            self.assertNotIn("secret", str(err))

    def test_unsigned_versions_unknown_types_and_payload_substitution_fc20(self):
        for path in ["envelope version","payload version","message type","unknown schema"]:
            v=self.base()
            if path=="envelope version": v["schema_version"]="1.1.0"
            elif path=="payload version": v["payload"]["schema_version"]="1.0.1"
            elif path=="message type": v["message_type"]="private.secret.value"
            else: v["payload"]["schema_id"]="some.unknown.type"
            err=self.bad(validate_envelope,v,code="schema.unsupported")
            self.assertNotIn("secret",str(err))
        v=self.base()
        v["payload"]=X["TypedPayload"]
        self.bad(validate_envelope,v)
        self.bad(validate_contract,"UnregisteredKind",{},code="schema.unsupported")

    def test_conditional_research_fields_and_revision_chain(self):
        v=copy.deepcopy(X["ResearchRequest"])
        v.update(target="both", vendor="test_siem", vendor_version="2026.1")
        validate_research_request(v)
        for version in ("LATEST","latest","*",""):
            w={**v,"vendor_version":version}
            self.bad(validate_research_request,w)
        w={**v,"target":"ares"}
        self.bad(validate_research_request,w)
        w=copy.deepcopy(v)
        del w["vendor"]
        self.bad(validate_research_request,w)
        v.update(revision=2,prior_request_revision=1)
        validate_research_request(v)
        for w in ({**v,"prior_request_revision":2},{**v,"revision":1},
                  {k:x for k,x in v.items() if k!="prior_request_revision"}):
            self.bad(validate_research_request,w)
        self.bad(validate_research_request,{**v,"criteria":[]})
        self.bad(validate_research_request,{**v,"criteria":v["criteria"]+v["criteria"]})
        w=copy.deepcopy(v)
        del w["criteria"][0]["unit"]
        self.bad(validate_research_request,w)

    def test_refs_must_contain_exact_immutable_revision_and_digest(self):
        ref=copy.deepcopy(X["VersionRef"])
        self.assertNotIn("content_digest", validate_contract("VersionRef",ref))
        for kind in ("evidence","candidate","release","schema","bundle"):
            ref["entity"]["kind"]=kind
            self.bad(validate_contract,"VersionRef",ref)
        ref["content_digest"]="0"*64
        validate_contract("VersionRef",ref)
        ref["content_digest"]="G"*64
        self.bad(validate_contract,"VersionRef",ref)
        pr=copy.deepcopy(X["ProtectedRef"])
        del pr["version"]["content_digest"]
        self.bad(validate_contract,"ProtectedRef",pr)

    def test_detached_dicts_and_immutable_models(self):
        v=self.base()
        model=MessageEnvelope.from_dict(v)
        baseline=model.envelope_digest()
        v["payload"]["data"]["criteria"].clear()
        model.to_dict()["payload"]["data"]["criteria"].clear()
        self.assertEqual(model.envelope_digest(), baseline)
        self.assertEqual(model.command_fingerprint(Principal.from_dict(X["Principal"])), F["identities"]["research_create_command"])
        for cls in (EntityRef,ResearchRequest,Observation,Scope):
            self.assertEqual(cls(**X[cls.NAME]).to_dict(), X[cls.NAME])


class IdentityAndIsolationTests(ContractCase):
    def test_pinned_transport_and_semantic_ids(self):
        env=self.base()
        self.assertEqual(envelope_digest(env),F["identities"]["research_create_envelope"])
        self.assertEqual(envelope_digest(X["research.created"]),F["identities"]["research_created_envelope"])
        self.assertEqual(command_fingerprint(env,X["Principal"]),F["identities"]["research_create_command"])
        self.bad(command_fingerprint,X["research.created"],X["Principal"])

    def test_fc02_transport_differences_never_change_command_effect(self):
        v=self.base()
        ops=command_fingerprint(v,X["Principal"])
        full=envelope_digest(v)
        for k,newvalue in {"message_id":X["ResearchRequest"]["research_id"],
                           "producer_id":X["ResearchRequest"]["research_id"],
                           "occurred_at":"2027-01-02T03:04:05.000000Z",
                           "correlation_id":X["ResearchRequest"]["research_id"],
                           "causation_id":X["ResearchRequest"]["research_id"],
                           "partition_key":"another-shard"}.items():
            with self.subTest(field=k):
                w={**v,k:newvalue}
                self.assertEqual(command_fingerprint(w,X["Principal"]),ops)
                self.assertNotEqual(envelope_digest(w),full)

    def test_fc01_semantic_principal_payload_and_policy_cannot_be_substituted(self):
        v=self.base()
        pri=X["Principal"]
        expected=command_fingerprint(v,pri)
        for k,newvalue in {"principal_kind":"service","principal_id":v["message_id"],"effective_role":"reader"}.items():
            self.assertNotEqual(command_fingerprint(v,{**pri,k:newvalue}),expected)
        for mutate in (lambda d:d.update(input_count=5),lambda d:d["input_set"]["version"].update(content_digest="f"*64),
                       lambda d:d["criteria"][0].update(required=False),lambda d:d["policy_ref"].update(revision=2)):
            w=self.base()
            mutate(w["payload"]["data"])
            self.assertNotEqual(command_fingerprint(w,pri),expected)
        # A claimed identity is not a field of the client command's data.
        w=self.base(); w["payload"]["data"]["principal"]=pri
        self.bad(command_fingerprint,w,pri)

    def test_fc03_scope_is_all_three_parts_even_with_same_local_ids(self):
        env=self.base(); original=X["Scope"]
        wrong=X["Principal"]["principal_id"]
        for key in original:
            impostor={**original,key:wrong}
            self.bad(command_fingerprint,env,{**X["Principal"],"scope":impostor},code="scope.denied")
            for typ in ("EntityRef","VersionRef","ProtectedRef","PolicyRef"):
                self.bad(check_reference,typ,X[typ],impostor,code="scope.denied")
            w=self.base()
            w["payload"]["data"]["policy_ref"]["entity"]["scope"]=impostor
            self.bad(validate_envelope,w,code="scope.denied")
        self.assertEqual(check_reference("EntityRef", X["EntityRef"],original),X["EntityRef"])

    def test_fc04_creation_intent_and_revision_preconditions(self):
        e=self.base()
        e["subject"]["id"]=e["producer_id"]
        self.bad(validate_envelope,e)
        e=self.base(); e["payload"]["data"]["client_operation_id"]=e["producer_id"]
        self.bad(validate_envelope,e)
        self.bad(validate_envelope,{**self.base(),"expected_revision":1})
        e=self.base(); e["subject"]=X["EntityRef"]; e["message_type"]="research.revise"
        e["payload"]["schema_id"]="research.revise"; e["expected_revision"]=1
        first=command_fingerprint(e,X["Principal"])
        e["expected_revision"]=2
        self.assertNotEqual(command_fingerprint(e,X["Principal"]), first)
        self.bad(validate_envelope,{**e,"resulting_revision":3})
        event=copy.deepcopy(X["research.created"])
        event["payload"]["data"]["research_ref"]["revision"]=2
        self.bad(validate_envelope,event)

    def test_fc16_upload_position_not_input_digest_is_file_identity(self):
        a=X["FileDeliveryIdentity"]
        self.assertEqual(file_delivery_key(a),X["Observation"]["delivery_key"])
        self.assertTrue(same_file_delivery(a,copy.deepcopy(a)))
        pos={**a,"record_position":1}
        self.assertFalse(same_file_delivery(a,pos))
        self.assertNotEqual(file_delivery_key(a),file_delivery_key(pos))
        self.assertFalse(same_file_delivery(a,{**a,"upload_id":X["Observation"]["source_id"]}))
        changed={**a,"input_digest":"f"*64}
        self.assertEqual(file_delivery_key(a),file_delivery_key(changed))
        self.bad(same_file_delivery,a,changed,code="integrity.failed")
        self.bad(file_delivery_key,{**a,"record_position":-1})
        v=copy.deepcopy(X["Interpretation"])
        validate_contract("Interpretation", {**v,"interpretation_revision":2})
        self.assertEqual(v["observation_id"],X["Observation"]["observation_id"])

    def test_fc20_expired_protected_ref_remains_observable_but_unusable(self):
        r=X["Observation"]["input_ref"]
        check_reference("ProtectedRef",r,X["Scope"],at="2026-03-11T10:14:59.999999Z")
        self.bad(check_reference,"ProtectedRef",r,X["Scope"],at=r["available_until"],code="input.expired")
        self.bad(check_reference,"ProtectedRef",r,F["scope_t2"],at=r["available_until"],code="scope.denied")
        self.assertEqual(Observation.from_dict(X["Observation"])["input_ref"],r)

    def test_reject_partial_interpretations_and_separate_output_confirmation(self):
        p=copy.deepcopy(X["ProcessingOutcome"])
        no_bundle={k:v for k,v in p.items() if k!="bundle_ref"}
        self.bad(validate_contract,"ProcessingOutcome",no_bundle)
        self.bad(validate_contract,"ProcessingOutcome",{**p,"result":"invalid_value"})
        validate_contract("ProcessingOutcome",{**no_bundle,"result":"buffer_expired","reason_code":"input.expired"})
        self.bad(validate_contract,"ProcessingOutcome",{**p,"result":"output_pending"})
        fields=copy.deepcopy(X["Interpretation"])
        del fields["fields"]["data"]["user"]
        self.bad(validate_contract,"Interpretation",fields)
        fields=copy.deepcopy(X["Interpretation"]); fields["fields"]["data"]["bytes"]=0
        validate_contract("Interpretation",fields)
        self.bad(validate_contract,"OutputStatus",{**X["OutputStatus"],"status":"confirmed"})
        validate_contract("OutputStatus",{**X["OutputStatus"],"status":"confirmed","receipt_ref":X["ProtectedRef"]})

    def test_s04_stale_snapshot_digest_or_false_pass_is_not_valid(self):
        c=copy.deepcopy(X["Candidate"]); c["content_digest"]="f"*64
        self.bad(validate_contract,"Candidate",c,code="integrity.failed")
        r=copy.deepcopy(X["ValidationReport"])
        r["results"][0].update(outcome="fail",reason_code="validation.failed")
        self.bad(validate_contract,"ValidationReport",r)
        r.update(outcome="fail")
        validate_contract("ValidationReport",r)
        rel=copy.deepcopy(X["Release"])
        del rel["candidate"]["content_digest"]
        self.bad(validate_contract,"Release",rel)
        w=copy.deepcopy(X["ExampleRecord"]); del w["expected_fields"]
        self.bad(validate_contract,"ExampleRecord",w)

    def test_bounded_public_errors_do_not_echo_input_or_other_tenants(self):
        for code, (category, reason, retry) in ERRORS.items():
            e=safe_error(code,X["Scope"],self.base()["operation_id"])
            self.assertEqual((e["category"],e["safe_reason"],e["retry_action"]),(category,reason,retry))
            self.bad(validate_contract,"ErrorEnvelope",{**e,"safe_reason":"secret-marker"})
        deny=safe_error("scope.denied",X["Scope"],self.base()["operation_id"])
        self.bad(validate_contract,"ErrorEnvelope",{**deny,"actual_revision":7})
        self.bad(safe_error,"an.unknown.error",X["Scope"],self.base()["operation_id"],code="schema.unsupported")

    def test_schema_catalog_has_separate_declared_commands_and_events(self):
        self.assertEqual(MESSAGES["task.enqueue"][0],"command")
        self.assertEqual(MESSAGES["task.requested"][0],"event")
        e=self.base()
        for update in ({"kind":"event"},{"kind":"command","resulting_revision":1}):
            self.bad(validate_envelope,{**e,**update})


if __name__ == "__main__":
    unittest.main()
