"""Safe explicit public chain workbench receipts, no authored bodies or samples."""
import unittest
from uuid import uuid4
from ares_core.contracts import canonical_json
from ares_core.research_trace import public_projection

def row(tool,args,summary):
    return {"decision":{"action":"tool","tool_id":"normalization.asset."+tool,"args":args,
                        "rule":{"private":"PRIVATE_CHAIN_PAYLOAD"}},"call_id":str(uuid4()),
            "state":"settled","receipt":"success","summary":summary}
def project(rows):return public_projection({"run":{"status":"stopped"},"tasks":[{"domain":"normalization","state":"WAIT_INPUT","turns":rows}]})
class ChainTraceTests(unittest.TestCase):
    def test_safe_exact_slots_and_reason_no_private_projection(self):
        secret="PRIVATE_CHAIN_PAYLOAD"
        out=project([
          row("chain_find",{"kind":"transform","mode":"terminal","semantic_slot":2,"ref":secret},{"slots":[1,3],"total":5,"entries":[secret]}),
          row("chain_read",{"kind":"dictionary","slot":7},{"found":True,"disclosed":True,"content":secret}),
          row("chain_preview",{"sample":1,"capture_slot":2,"semantic_slot":3,"transform_slots":[0,2,2]},
              {"compatible":False,"accepted":False,"reason":"type_mismatch","steps":3,"input":secret,"output":secret,"operation":secret}),
          row("test",{"target":"draft","slot":1},{"passed":False,"positive":False,"negative":True,"boundary":False,
               "training_fit":True,"checks":10,"reuse_available":False,"private":secret})])
        turns=out["tasks"][0]["turns"]
        self.assertEqual(turns[0]["decision"]["tool_id"],"normalization.asset.chain_find")
        self.assertEqual(turns[0]["decision"]["args"],{"kind":"transform","mode":"terminal","semantic_slot":2})
        self.assertEqual(turns[1]["summary"],{"found":True,"disclosed":True})
        self.assertEqual(turns[2]["decision"]["args"]["transform_slots"],[0,2,2])
        self.assertEqual(turns[2]["summary"],{"compatible":False,"accepted":False,"reason":"type_mismatch","steps":3})
        self.assertNotIn(secret.encode(),canonical_json(out))
        self.assertEqual(public_projection(out),out)
    def test_malformed_slot_list_and_free_text_dropped(self):
        out=project([row("chain_preview",{"sample":False,"capture_slot":999,"semantic_slot":16,"transform_slots":[0,16]},
                  {"reason":"PRIVATE_CHAIN_PAYLOAD","steps":1000,"accepted":"yes","compatible":True,"output":"PRIVATE_CHAIN_PAYLOAD"})])
        r=out["tasks"][0]["turns"][0]
        self.assertEqual(r["decision"]["args"],{})
        self.assertEqual(r["summary"],{"compatible":True})
        self.assertNotIn(b"PRIVATE_CHAIN_PAYLOAD",canonical_json(out));self.assertEqual(public_projection(out),out)

if __name__=="__main__":unittest.main()
