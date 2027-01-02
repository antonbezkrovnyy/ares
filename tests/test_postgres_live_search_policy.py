"""PG owner policy and claim fence; only literal public query leaves fixture."""
import os,unittest
from ares_core.f07_pilot import runtime_binary
from ares_core.contracts import canonical_json,digest_bytes
from ares_core.parser_searxng import FORMAT,SearchPolicyError
from ares_core.postgres_control_binding import configure,verify_binding
from ares_core.postgres_f07_bridge import scan_once
from ares_core.postgres_live_search import install,revoke,status,for_claim
from ares_core.postgres_live_material import prepare_live_lexical
import test_postgres_occurrence_control as fixture
DSN=os.environ.get('ARES_TEST_POSTGRES_DSN')

@unittest.skipUnless(DSN and runtime_binary(),'actual PostgreSQL and Rust required')
class PGSearchPolicyTests(unittest.TestCase):
    def test_exact_owner_policy_current_claim_revocation_and_absolute_deadline(self):
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission');self.addCleanup(f.doCleanups);f.setUp();configure(f.root,f.store,**f.kw)
        private='synthetic local raw confidential fixture';f.send(private.encode());scan_once(f.root,f.store)
        _,_,q=verify_binding(f.root,f.store);claim=q.claim(fixture.uid(),lease_seconds=45,authorize=True)
        self.assertIsNone(for_claim(f.root,f.store,q,private,claim));self.assertFalse(status(f.root,f.store)['enabled'])
        p={'format':FORMAT,'scope':q.scope,'source':q.source,'operator_id':q.operator,'expires_at_epoch':f.f.policy['expires_at_epoch'],'public_query_egress_authorized':True,'max_queries':1,'max_results':2,'timeout_seconds':5,'max_response_bytes':4096,'max_result_chars':128,'topics':[{'id':'public-format','label':'JSON format documentation','public_query':'RFC 8259 JSON syntax'}]}
        b=canonical_json(p);sha=digest_bytes(b)
        with self.assertRaises(SearchPolicyError):install(f.root,f.store,b,sha,authorize=False)
        self.assertTrue(install(f.root,f.store,b,sha,authorize=True)['enabled']);self.assertTrue(install(f.root,f.store,b,sha,authorize=True)['enabled'])
        seen=[]
        def transport(query,policy):seen.append(query);return canonical_json({'results':[{'url':'https://www.rfc-editor.org/rfc/rfc8259','title':'JSON syntax','content':'Untrusted external reference.'}]})
        search=for_claim(f.root,f.store,q,private,claim,transport=transport)
        with self.assertRaises(SearchPolicyError):search.search(private)
        summary,result=search.search('public-format');self.assertEqual(summary['status'],'results');self.assertEqual(result['classification'],'untrusted_public_search_result');self.assertEqual(seen,['RFC 8259 JSON syntax'])
        self.assertEqual(search.search('public-format'),(summary,result));self.assertEqual(len(seen),1)
        with prepare_live_lexical(f.root,f.store,claim,scheduler_capacity=1,authorize_local_material=True) as prepared:
            op=fixture.uid();worker=fixture.uid();deadline=min(claim['expires'],claim['lease_until'])
            admitted=prepared.admit(op,deadline_epoch=deadline,executor_id=worker,authorize=True)
            self.assertEqual(prepared.admit(op,deadline_epoch=deadline,executor_id=worker,authorize=True),admitted)
            from datetime import datetime
            self.assertLess(datetime.fromisoformat(admitted['admission']['expires_at'].replace('Z','+00:00')).timestamp(),deadline)
        self.assertFalse(revoke(f.root,f.store,authorize=True)['enabled'])
        with self.assertRaises(SearchPolicyError):search.search('public-format')
        self.assertIsNone(for_claim(f.root,f.store,q,private,claim,transport=transport));self.assertEqual(len(seen),1)
        with self.assertRaises(SearchPolicyError):install(f.root,f.store,b,sha,authorize=True)
        with q.session._native_occurrence_atomic() as db:
            self.assertNotIn(private,str(db.execute('SELECT body FROM pg_live_search_policy').fetchall()))
