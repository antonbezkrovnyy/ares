"""Offline user-facing CLI path and real Rust; Docker lifecycle has separate CI."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from ares_core.domains.examples import SOURCE, baseline_record
from ares_core.f07_pilot import runtime_binary


@unittest.skipUnless(runtime_binary(),"build the real Rust runtime or set ARES_RUNTIME_BIN")
class LocalStandOps(unittest.TestCase):
    def cli(self,module,root,*args,input=None,code=0):
        # Every call starts a fresh OS process, using the same installation.
        # It cannot inherit a real provider credential.
        env={k:v for k,v in os.environ.items() if k not in
             {"ARES_MODEL_API_KEY","OPENAI_API_KEY","PARSER_AI_API_KEY","ARES_APPROVED_CHAT_BASE_URL"}}
        env["PYTHONDONTWRITEBYTECODE"]="1"
        child=subprocess.run([sys.executable,"-m","ares_core."+module,"--root",str(root),
                              "--runtime",str(runtime_binary()),*map(str,args)],
                             input=input,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=30)
        self.assertEqual(child.returncode,code,child.stdout.decode(errors="replace")+child.stderr.decode(errors="replace"))
        return json.loads(child.stdout) if child.stdout else None

    def op(self,root,*args,**kw):
        return self.cli("runtime_stand",root,*args,**kw)

    def sample(self,root,*args,**kw):
        return self.cli("stand_sample",root,*args,**kw)

    def test_sample_prepare_approval_persistence_manual_replay_and_copy(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"stand"
            init=self.op(root,"init","--demo-policy","--source",SOURCE)
            self.assertIsNone(init["active"])
            draft=self.sample(root,"prepare")
            self.assertEqual(draft["status"],"prepared_not_approved")
            self.assertEqual(self.op(root,"status")["runtime"]["accepted"],0)
            self.sample(root,"ingest",code=2)  # no implicit approval flag
            self.sample(root,"prepare",code=2)  # never overwrite exact prior plan/upload
            d=root/"synthetic-sample"
            one=self.op(root,"admit-native","--rules",d/"rules-kv.json","--examples",d/"controls-kv.json")
            self.assertIsNone(self.op(root,"status")["active"])
            self.op(root,"activate-native","--bundle-id",one["bundle_id"],"--expected-bundle-id","none","--operation-id",uuid4())
            # A replaced file may not inherit the earlier synthetic designation
            # or approval, even if still small and locally supplied.
            sample=d/"sample.log"; expected=sample.read_bytes()
            sample.write_bytes(expected[:-2]+b"X\n")
            self.sample(root,"ingest","--approve-local-processing",code=2)
            self.assertEqual(self.op(root,"status")["runtime"]["accepted"],0)
            sample.write_bytes(expected)
            original=self.sample(root,"ingest","--approve-local-processing")
            self.assertEqual(original["outcomes"],{"complete":1,"unknown_format":2})
            self.assertEqual(original["manifest"]["file_sha256"],draft["sha256"])
            self.assertTrue(original["manifest"]["local_processing_authorized"])
            self.assertFalse(original["manifest"]["external_transfer_authorized"])
            self.op(root,"collect","--limit",32)
            pending=self.op(root,"pending","--after",0,"--limit",32)["pending"]
            self.assertEqual(len(pending),2)
            self.assertTrue(all(r["status"]=="awaiting_plan" and r["task_ref"] is None for r in pending))
            restart=self.op(root,"status")
            self.assertEqual(restart["scope"],init["scope"])
            self.assertEqual(restart["active"],one)
            self.assertEqual(restart["runtime"]["accepted"],3)
            duplicate=self.sample(root,"ingest","--approve-local-processing")
            self.assertEqual(duplicate["duplicate_deliveries"],3)
            self.assertEqual(duplicate["new_observations"],0)
            self.assertEqual([x["observation_id"] for x in duplicate["rows"]],
                             [x["observation_id"] for x in original["rows"]])
            two=self.op(root,"admit-native","--rules",d/"rules-expanded.json","--examples",d/"controls-expanded.json",
                        "--previous-bundle-id",one["bundle_id"])
            self.op(root,"activate-native","--bundle-id",two["bundle_id"],"--expected-bundle-id",one["bundle_id"],
                    "--operation-id",uuid4())
            oid=original["rows"][1]["observation_id"]
            replay=self.op(root,"replay-native","--observation-id",oid,"--expected-bundle-id",two["bundle_id"],
                           "--operation-id",uuid4())
            self.assertEqual((replay["outcome"],replay["attempt"],replay["feedback_resolved"]),("complete",2,False))
            self.assertEqual(self.op(root,"feedback","--observation-id",oid,"--attempt",1)["status"],"awaiting_plan")
            self.assertEqual(self.op(root,"observation","--observation-id",original["rows"][2]["observation_id"])["outcome"],
                             "unknown_format")
            opid=uuid4()
            export=self.op(root,"export","--operation-id",opid)
            copied=self.op(root,"read-export","--operation-id",opid)
            # read-export CLI provides the exact F07 canonical JSON bytes.
            from ares_core.contracts import canonical_json
            self.assertEqual(sha256(canonical_json(copied)).hexdigest(),export["digest"])
            self.assertEqual({x["core"]["subject"] for x in copied},{"stand-kv-actor","stand-json-actor"})
            self.assertEqual({x["bundle_id"] for x in copied},{one["bundle_id"],two["bundle_id"]})
            output=root/"events"/export["filename"]
            output.write_bytes(b"[]")
            self.op(root,"read-export","--operation-id",opid,code=1)

    def test_stdin_bridge_exact_digest_scope_approval_and_no_extra_raw_copy(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/"stand"
            scope=self.op(root,"init","--demo-policy","--source",SOURCE)["scope"]
            self.sample(root,"prepare")
            d=root/"synthetic-sample"
            pin=self.op(root,"admit-native","--rules",d/"rules-kv.json","--examples",d/"controls-kv.json")
            self.op(root,"activate-native","--bundle-id",pin["bundle_id"],"--expected-bundle-id","none","--operation-id",uuid4())
            body=(baseline_record(user="stand-local-actor",object="stand-local-document",bytes="91")+"\n").encode()
            uid=str(uuid4())
            args=["--scope-json",json.dumps(scope),"--source",SOURCE,"--upload-id",uid,
                  "--sha256",sha256(body).hexdigest(),"--classification","noncustomer_local_fixture",
                  "--max-file-bytes",str(len(body)),"--max-rows","1"]
            self.cli("stand_input",root,*args,input=body,code=2)
            self.cli("stand_input",root,*args,"--approve-local-processing",input=body+b"x",code=2)
            self.assertEqual(self.op(root,"status")["runtime"]["accepted"],0)
            first=self.cli("stand_input",root,*args,"--approve-local-processing",input=body)
            second=self.cli("stand_input",root,*args,"--approve-local-processing",input=body)
            self.assertEqual((first["new_observations"],second["duplicate_deliveries"]),(1,1))
            self.assertEqual(self.op(root,"status")["runtime"]["retained_count"],0)
            self.assertFalse(list(root.rglob("input.log")))
            self.assertNotIn("stand-local-actor",json.dumps(first))


if __name__=="__main__":
    unittest.main()
