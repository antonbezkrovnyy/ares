
import os,sys,sqlite3,http.client,unittest,threading,importlib.util
from tempfile import TemporaryDirectory
from pathlib import Path
from uuid import uuid4
from ares_core.domains import SOURCE
from ares_core.runtime_stand import RuntimeStand
from ares_core.runtime_flow import RuntimeFlow
from ares_core.stand_observation_anchor import anchor
from ares_core.stand_ops_metrics import observe,render
from ares_core.stand_metrics_server import Server,Source,MetricsServerError,credential

def get(server,token=None,path='/metrics',duplicate=False):
    c=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
    try:
        c.putrequest('GET',path)
        if token is not None:c.putheader('Authorization','Bearer '+token)
        if duplicate:c.putheader('Authorization','Bearer '+token)
        c.endheaders();r=c.getresponse();return r.status,r.read()
    finally:c.close()

class MetricsTests(unittest.TestCase):
    def test_partial_closed_finite_metrics(self):
        r={'observed_at':1,'runtime':None,'live':{'configured':True,'queue_policy_revoked':False,'queue_policy_expires_at_epoch':200,'capacity':{'jobs':10,'parallel':2},'counters':{'expired_skipped':0,'enqueued':3,'capacity_blocked':0},'job_states':{'queued':2,'needs_reconcile':1,'secret-label':4},'candidate_states':None,'publication_states':{'provisional_published':1}},'accounting':None,'preview':None}
        s=render(r);self.assertIn('ares_ops_runtime_available 0',s);self.assertIn('ares_ops_live_jobs{state="queued"} 2',s);self.assertNotIn('secret-label',s);self.assertNotIn('ares_ops_live_candidates{',s)
        self.assertIn('ares_ops_live_publications{state="provisional_published"} 1',s)
    def test_postgres_marker_never_emits_stale_sqlite_control(self):
        with TemporaryDirectory() as work:
            root=Path(work)/'stand'
            with RuntimeStand.create(root,SOURCE,demo_profile=True,runtime_binary=Path(sys.executable)):
                pass
            before=observe(root)
            self.assertIsNotNone(before['runtime'])
            self.assertIsNotNone(before['live'])
            marker=root/'postgres-control.json';marker.write_text('{}');marker.chmod(0o600)
            after=observe(root)
            self.assertIsNotNone(after['runtime'])
            self.assertIsNone(after['live'])
            self.assertIsNone(after['accounting'])
            self.assertIsNone(after['feedback'])
            rendered=render(after)
            self.assertIn('ares_ops_live_metadata_available 0',rendered)
            self.assertNotIn('ares_ops_live_jobs{',rendered)

    def test_actual_authenticated_loopback_and_active_wal(self):
        with TemporaryDirectory() as work:
            root=Path(work)/'stand'
            with RuntimeStand.create(root,SOURCE,demo_profile=True,runtime_binary=Path(sys.executable)) as st:
                scope=st.scope;policy=st.policy
            token='a'*64;f=Path(work)/'scrape-token';f.write_text(token+'\n');f.chmod(0o600)
            auth=credential(f);self.assertEqual(auth,token.encode())
            source=Source(root)
            with self.assertRaises(MetricsServerError):Server(source,auth,bind='0.0.0.0',port=0)
            def pin(sc,src):return {'scope':sc,'source_id':src,'bundle_id':'a'*64,'artifact_digest':'b'*64,'runtime_version':'1.0.0'}
            def evaluate(*_):return {'outcome':'unknown_format','diagnostics':['parser.no_match'],'matched_parsers':[],'event':None}
            with anchor(root),RuntimeFlow.open_existing(root/'runtime.db',root/'events',pin,evaluate,policy=policy,busy_timeout_seconds=3) as flow:
                for _ in range(2):
                    with Server(source,credential(f),port=0) as server:
                        t=threading.Thread(target=server.serve_forever);t.start()
                        try:
                            self.assertEqual(get(server)[0],401);self.assertEqual(get(server,'b'*64)[0],401);self.assertEqual(get(server,token,duplicate=True)[0],401);self.assertEqual(get(server,token,path='/metrics?x=raw')[0],404)
                            flow.ingest_bytes(scope,SOURCE,str(uuid4()),0,b'PRIVATE_METRICS_SYNTHETIC')
                            code,body=get(server,token);self.assertEqual(code,200);self.assertIn(b'ares_ops_runtime_available 1',body);self.assertIn(b'ares_ops_runtime_outcomes{state="unknown_format"}',body)
                            self.assertNotIn(b'PRIVATE_METRICS_SYNTHETIC',body);self.assertNotIn(token.encode(),body);self.assertNotIn(str(scope).encode(),body)
                        finally:server.shutdown();t.join(5)
                r=observe(root);self.assertEqual(r['runtime']['accepted_observations'],2)
                spec=importlib.util.spec_from_file_location('ares_ops',Path(__file__).resolve().parents[1]/'scripts'/'ares-ops.py');ops=importlib.util.module_from_spec(spec);spec.loader.exec_module(ops)
                self.assertIn('ares_ops_runtime_accepted_observations 2',ops.metric_samples(render(r)))
