"""Private AST semantics, not official XP execution."""
import copy
from datetime import datetime,timezone
import hashlib,ipaddress,json,re
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from ares_core.bundle_registry import BundleError,BundleRegistry
from ares_core.contracts import content_digest
from ares_core.domains import RuleSet,ref,parse,normalize,demo_rules
from ares_core.f07_pilot import runtime_binary,RustRuntime
from ares_core.mp_xp_demo import fixture_facts,fixture_raw,fixture_mapping,fixture_suite
from ares_core.mp_xp_export import compile_xp,_compile,build_candidate,export_candidate,XPPolicy,capability_matrix,verify_official_sdk,SDK_FORMAT,run_approved_request
from ares_core.siem_handoff import HandoffPolicy
from ares_core.asa106100_fixture import owner_rules
class _Drop(Exception):pass
def evaluate_ast(rules,mapping,raw,*,captured_raw=None):
    cond,rows=_compile(rules,mapping);env={"$ares_raw":raw if captured_raw is None else captured_raw}
    def ev(e):
        if e.kind=="literal":return e.value
        if e.kind=="var":return env[e.value]
        if e.kind=="auto_body":return raw
        if e.kind=="item":return env["_"]
        if e.kind=="list_at":return ev(e.args[0])[e.value]
        if e.kind in ("map","filter"):
            sequence=ev(e.args[0]);assert type(sequence)is list and "_" not in env
            out=[]
            for item in sequence:
                env["_"]=item
                try:value=ev(e.args[1])
                finally:del env["_"]
                if e.kind=="map":out.append(value)
                elif value:out.append(item)
            return out
        if e.kind=="not":return not ev(e.args[0])
        if e.kind=="bin":
            a,b=map(ev,e.args);op=e.value
            if op=="and":return bool(a and b)
            if op=="or":return bool(a or b)
            if op=="==":return a==b
            if op=="!=":return a!=b
            if op=="<":return a<b
            if op=="<=":return a<=b
            if op==">":return a>b
            if op==">=":return a>=b
            if op=="+":return a+b
            if op=="-":return a-b
            if op=="mod":return a%b
            raise AssertionError(op)
        args=list(map(ev,e.args));name=e.value
        if name=="length":return len(args[0])
        if name=="substr":
            s,start,count=args;assert 0<=start<len(s) and 0<count<=len(s)-start
            return s[start:start+count]
        if name=="find_substr":
            pos=args[0].find(args[1]);return pos if pos>=0 else None
        if name=="replace":
            s,repl,pattern=args
            if len(pattern)==1:
                assert pattern.isascii() and (pattern.isalnum() or pattern in "= -._:/+@,")
                return s.replace(pattern,repl)
            assert pattern=="[ -~]" or re.fullmatch(r"\[[A-Za-z0-9]-[A-Za-z0-9]\]",pattern)
            return re.sub(pattern,repl,s)
        if name=="split":return args[0].split(args[1])
        if name=="join":return args[1].join(args[0])
        if name=="unique":return list(dict.fromkeys(args[0]))
        if name=="hex_to_string":return bytes.fromhex(args[0]).decode("utf-8")
        if name=="strip_all":
            s,prefix,postfix=args;assert prefix==" " and postfix is None;return s.lstrip(" ")
        if name=="number":
            m=re.match(r"[+-]?[0-9]+",args[0]);return int(m.group()) if m else None
        if name=="ipv4":
            try:return str(ipaddress.IPv4Address(args[0]))
            except ValueError:return None
        if name=="datetime":
            try:return datetime.fromisoformat(args[0])
            except ValueError:return None
        if name=="datetime_to_epoch":
            try:return int(args[0].timestamp())
            except (OverflowError,ValueError,OSError):return None
        if name=="epoch_to_datetime":
            try:return datetime.fromtimestamp(args[0],timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")
            except (OverflowError,ValueError,OSError):return None
        raise AssertionError(name)
    def run(rows):
        for s in rows:
            if s.kind=="assign":env[s.target]=ev(s.expr)
            elif s.kind=="if":
                if ev(s.expr):run(s.body)
            elif s.kind=="drop":raise _Drop
            else:raise AssertionError(s)
    try:
        if not ev(cond):return None
        run(rows)
    except _Drop:
        assert all(k.startswith("$") for k in env);return None
    return {k:v for k,v in env.items() if not k.startswith("$")}
def mutate(rules,cp=None,cn=None):
    d=rules.to_dict();p=d["parsers"][0];n=d["normalizers"][0]
    if cp:cp(p)
    n["parser"]=ref(p)
    if cn:cn(n)
    for t in d["taxonomies"]:t["normalization"]=ref(n)
    return RuleSet.from_dict(d)
class CompilerTests(unittest.TestCase):
    def test_independent_controls_determinism(self):
        rules,_,ex,_,mapping,target=fixture_suite();formula=compile_xp(rules,mapping)
        self.assertEqual(hashlib.sha256(formula.encode()).hexdigest(),"b432f6feda1c81ecb4d3eb1dbb801effbb84f187ddc7cf06e13f0282d2fc01b1")
        self.assertTrue(formula.startswith("TEXT = '{$ares_raw=REST}'\nCOND = "))
        self.assertNotIn(" mod ",formula);self.assertEqual(formula.count("mod("),3)
        for absent in ("regex(","match(","submessage(","eval(","NUMBER}"):self.assertNotIn(absent,formula)
        for e,t in zip(ex,target):
            with self.subTest(e["id"]):self.assertEqual(evaluate_ast(rules,mapping,e["raw"]),t["expected"])
        self.assertTrue(all(x["status"] in ("blocked","candidate_unverified") for x in capability_matrix()["rows"]))
    def test_supplied_sdk_source_category_spelling_and_versioned_capability(self):
        from ares_core.mp_xp_export import MAPPING_FORMAT_EXTENDED
        rules,_,examples,_,mapping,_=fixture_suite()
        extended=copy.deepcopy(mapping);extended["format"]=MAPPING_FORMAT_EXTENDED
        category=next(r for r in extended["fields"] if r["target"]=="event_src.category")
        category["value"]="Host-based firewall"
        formula=compile_xp(rules,extended)
        self.assertIn('"Host-based firewall"',formula)
        self.assertEqual(evaluate_ast(rules,extended,examples[0]["raw"])["event_src.category"],"Host-based firewall")
        category["value"]="Host-based firewal"
        with self.assertRaisesRegex(BundleError,"xp.mapping_constant"):compile_xp(rules,extended)
        category.clear();category.update(target="event_src.category",required=True,kind="lookup",field="action",
                     mapping={"deny":"Host-based firewall","allow":"Host-based firewall"})
        self.assertEqual(evaluate_ast(rules,extended,examples[0]["raw"])["event_src.category"],"Host-based firewall")
        category["mapping"]["allow"]="Host-based firewal"
        with self.assertRaisesRegex(BundleError,"xp.mapping_lookup"):compile_xp(rules,extended)
        legacy=copy.deepcopy(mapping);category=next(r for r in legacy["fields"] if r["target"]=="event_src.category")
        for value in ("Host-based firewall","Host-based firewal"):
            category["value"]=value
            with self.assertRaisesRegex(BundleError,"xp.mapping_constant"):compile_xp(rules,legacy)
        for flags,expected in (({},"17f895ee92ec117efd11dedd7d8fed0439525c6bb91adc07169e9fbd293833dd"),
                               ({"chain":True},"4eaeb0ed62f34d44dd6f8d9e8d535587741065ab68e0e17ad0ed20fc372c377e"),
                               ({"parser_profiles":True},"889d489f3dea12543779df3fe943f242baf2a1952ead7375147efcf96498a748")):
            self.assertEqual(content_digest(capability_matrix(**flags)),expected)
        updated=capability_matrix(extended=True)
        self.assertEqual(updated["format"],"ares.mp-siem-xp-capabilities/1.1.1")
        self.assertNotEqual(content_digest(updated),"f814c70253d89c57d90014250ad0480acb4cef8b13be9af5425a04b178738660")
    def test_outer_whitespace_loss_in_rest_capture_fails_closed(self):
        rules,_,examples,_,mapping,target=fixture_suite()
        raw=examples[0]["raw"]
        self.assertEqual(evaluate_ast(rules,mapping,raw,captured_raw=raw),target[0]["expected"])
        self.assertIsNone(evaluate_ast(rules,mapping,raw+" ",captured_raw=raw))
        self.assertIsNone(evaluate_ast(rules,mapping," "+raw,captured_raw=raw))
        self.assertIsNone(evaluate_ast(rules,mapping,None,captured_raw=raw))
    def test_differential_mutations(self):
        rules=owner_rules("+05:30");mapping=fixture_mapping(rules);raw=fixture_raw(fixture_facts())
        rows=[raw[:i]+c+raw[i+1:] for i in range(0,len(raw),7) for c in (" ","~","é")]
        rows.extend(raw[:i]+raw[i+1:] for i in range(0,len(raw),3));rows.extend(raw+s for s in (" ","x","]","\t","\n"))
        rows.extend(fixture_raw(fixture_facts(src_port=v)) for v in ("0","65535","65536","01","+1","-1","1x","1.0",""))
        rows.extend(fixture_raw(fixture_facts(event_time_local=v)) for v in (
            "Jan 1 0001 00:00:00","Jan  1 1970 00:00:00","Dec 31 9999 23:59:59","Feb 29 1900 00:00:00",
            "Feb 29 2000 00:00:00","Feb 29 2100 00:00:00","Jun 31 2000 00:00:00","Feb 2 2024 24:00:00",
            "Feb 2 2024 00:00:60","Feb 2 2024 0:00:00","Feb 2 2024 00:00:00Z","Feb 02  2024 00:00:00"))
        for s in rows:
            native=normalize(rules,parse(rules,s,"cisco.asa.fixture"));actual=evaluate_ast(rules,mapping,s)
            self.assertEqual(actual is not None,native["outcome"]=="normalized")
            if actual:
                self.assertEqual(actual["time"],native["values"]["event_time"]["value"])
                self.assertEqual(actual["src.port"],native["values"]["source_port"]["value"])
    def test_utc_strict(self):
        def cp(p):next(x for x in p["template"]["parts"] if x["key"]=="event_time_local").update(mode="token",words=1)
        rules=mutate(owner_rules(None),cp=cp);mapping=fixture_mapping(rules)
        for stamp,utc in {"2024-02-29T23:59:59+05:30":"2024-02-29T18:29:59Z","1999-12-31T23:00:00-02:00":"2000-01-01T01:00:00Z","0001-01-01T00:00:00Z":"0001-01-01T00:00:00Z"}.items():
            self.assertEqual(evaluate_ast(rules,mapping,fixture_raw(fixture_facts(event_time_local=stamp)))["time"],utc)
        for stamp in ("2023-02-29T00:00:00Z","2024-01-01T00:00:00","2024-01-01T00:00:00.000Z","2024-01-01T00:00:00-00:00","2024-01-01T00:00:00+00:60","2024-01-01T00:00:00+24:00","2024-01-01T24:00:00Z","2024-01-01T00:00:60Z","0001-01-01T00:00:00+00:01","9999-12-31T23:59:59-00:01"):
            self.assertIsNone(evaluate_ast(rules,mapping,fixture_raw(fixture_facts(event_time_local=stamp))))
    def test_optional_omission(self):
        def cn(n):next(f for f in n["fields"] if f["name"]=="source_port")["required"]=False
        rules=mutate(owner_rules("+05:30"),cn=cn);mapping=fixture_mapping(rules);row=next(f for f in mapping["fields"] if f["target"]=="src.port")
        row["required"]=False;raw=fixture_raw(fixture_facts(src_port="65536"));self.assertNotIn("src.port",evaluate_ast(rules,mapping,raw))
        row["required"]=True;self.assertIsNone(evaluate_ast(rules,mapping,raw))
    def test_unsupported_mapping_and_multi(self):
        rules,_,_,_,mapping,_=fixture_suite()
        with self.assertRaisesRegex(BundleError,"xp.unsupported_codec_or_format"):compile_xp(demo_rules(),mapping)
        for change in (lambda x:x["fields"].pop(next(i for i,r in enumerate(x["fields"]) if r["target"]=="time")),
            lambda x:x["fields"].append({"target":"evil.code","kind":"constant","required":True,"value":"x"}),
            lambda x:x["parser"].update(version="2.0.0"),
            lambda x:next(r for r in x["fields"] if r["target"]=="src.ip").update(field="device_host"),
            lambda x:next(r for r in x["fields"] if r["target"]=="status")["mapping"].pop("deny"),
            lambda x:next(r for r in x["fields"] if r["target"]=="event_src.vendor").update(value='cisco"; drop')):
            m=copy.deepcopy(mapping);change(m)
            with self.assertRaises(BundleError):compile_xp(rules,m)
        unsafe=mutate(rules,cp=lambda p:p["template"]["parts"][0].update(literal="\\"))
        with self.assertRaisesRegex(BundleError,"xp.unsupported_literal"):compile_xp(unsafe,fixture_mapping(unsafe))
        d=rules.to_dict();p=copy.deepcopy(d["parsers"][0]);p["id"]="other.parser";d["parsers"].append(p)
        with self.assertRaisesRegex(BundleError,"xp.parser_ambiguity"):compile_xp(RuleSet.from_dict(d),mapping)
@unittest.skipUnless(runtime_binary(),"actual Rust runtime required")
class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        self.rules,self.scope,self.examples,self.stage,self.mapping,self.target=fixture_suite()
        path=self.root/"bundles.db";r=BundleRegistry(path,RustRuntime(runtime_binary()).gate);suite=r.freeze_examples(self.scope,self.mapping["source_id"],self.examples)
        self.pin=r.admit(self.scope,self.mapping["source_id"],self.rules,suite);self.reg=BundleRegistry(path,None,mode="read_export")
        self.h=HandoffPolicy(self.scope,self.mapping["source_id"],self.rules.digest,suite,content_digest(self.stage),"mp_siem","28.0",True)
    def build(self,target=None,policy=None):
        target=self.target if target is None else target;policy=policy or XPPolicy(self.h,content_digest(self.mapping),content_digest(target))
        return build_candidate(self.reg,self.pin,policy,self.stage,self.mapping,target)
    def test_native_admitted_immutable(self):
        c=self.build();m=c["manifest"];self.assertTrue(c["local_validation"]["admitted_full_chain_gate_passed"]);self.assertFalse(m["sdk_verified"])
        self.assertEqual(len(c["sdk_replay_cases"]),17);self.assertEqual(sum(r["expected"] is not None for r in c["sdk_replay_cases"]),4)
        p=XPPolicy(self.h,content_digest(self.mapping),content_digest(self.target));args=(self.reg,self.pin,p,self.stage,self.mapping,self.target,self.root/"output")
        result=export_candidate(*args);self.assertEqual(result,export_candidate(*args))
        formula=Path(result["formula_path"]);self.assertEqual(formula.read_text(),c["formula"]);self.assertEqual(formula.stat().st_mode&0o077,0)
        formula.write_text("tamper")
        with self.assertRaisesRegex(BundleError,"export.conflict"):export_candidate(*args)
    def test_target_controls_policy(self):
        t=copy.deepcopy(self.target);t[0]["expected"]["src.port"]=42
        with self.assertRaisesRegex(BundleError,"xp.target_control_mismatch"):self.build(t)
        t=copy.deepcopy(self.target);t[0]["raw_sha256"]="a"*64
        with self.assertRaisesRegex(BundleError,"xp.control_binding"):self.build(t)
        with self.assertRaisesRegex(BundleError,"xp.policy"):self.build(policy=XPPolicy(self.h,"0"*64,content_digest(self.target)))
    def test_private_approved_request(self):
        r={"format":"ares.mp-siem-xp-request/1.0.0","pin":self.pin,"rules_digest":self.rules.digest,"examples_digest":self.h.examples_digest,
           "stage_controls":self.stage,"mapping":self.mapping,"target_controls":self.target}
        p=self.root/"request.json";p.write_text(json.dumps(r));p.chmod(0o600);h=hashlib.sha256(p.read_bytes()).hexdigest()
        args=(self.root/"bundles.db",p,h,self.root/"output")
        with self.assertRaisesRegex(BundleError,"xp.request_authority"):run_approved_request(*args,synthetic_authorized=False)
        p.chmod(0o644)
        with self.assertRaisesRegex(BundleError,"xp.request_private"):run_approved_request(*args,synthetic_authorized=True)
        p.chmod(0o600);res=run_approved_request(*args,synthetic_authorized=True);self.assertEqual(res["candidate_id"],self.build()["manifest"]["candidate_id"])
    def test_sdk_wrong_receipt_no_answers(self):
        c=self.build();b={"product_version":"28.0","rcc_sha256":"1"*64,"normalizer_cli_sha256":"2"*64,"taxonomy_sha256":"3"*64,
            "schema_sha256":"4"*64,"appendix_sha256":None,"macros_digest":"5"*64,"rcc_version":"fixture","normalizer_cli_version":"fixture"}
        class Bad:
            calls=0
            def compile_and_replay(self,**req):
                self.calls+=1;assert all(set(r)=={"id","raw_sha256","raw"} for r in req["inputs"]);return {"format":SDK_FORMAT}
        a=Bad()
        with self.assertRaisesRegex(BundleError,"xp.sdk_authorization"):verify_official_sdk(c,b,a,approved_binding_digest="9"*64,approved_candidate_id=c["manifest"]["candidate_id"])
        self.assertEqual(a.calls,0)
        with self.assertRaisesRegex(BundleError,"xp.sdk_receipt"):verify_official_sdk(c,b,a,approved_binding_digest=content_digest(b),approved_candidate_id=c["manifest"]["candidate_id"])
        self.assertEqual(a.calls,1);self.assertFalse(c["manifest"]["sdk_verified"])
