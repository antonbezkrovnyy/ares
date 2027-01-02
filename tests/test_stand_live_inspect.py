
import sqlite3,unittest,os,sys,subprocess,json
from tempfile import TemporaryDirectory
from pathlib import Path
from dataclasses import asdict
from ares_core.runtime_stand import CONFIG,FORMAT,_DEFAULT
from uuid import uuid4
from ares_core.contracts import canonical_json,content_digest
from ares_core.stand_live_inspect import view,InspectError
from ares_core.stand_live_parser_queue import SCHEMA as QUEUE
from ares_core.stand_live_raw_runner import SCHEMA as CANDIDATE
from ares_core.stand_live_provisional import SCHEMA as PUBLICATION
class InspectTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(':memory:');self.db.row_factory=sqlite3.Row;self.addCleanup(self.db.close)
        self.scope={k:str(uuid4()) for k in ('installation_id','tenant_id','environment_id')};self.source='synthetic.audit';self.operator=str(uuid4());self.stream=str(uuid4())
        self.identity={'scope':self.scope,'source':self.source,'operator_id':self.operator,'runtime_stream_id':self.stream}
        self.key=(canonical_json(self.scope).decode(),self.stream,self.source,self.operator)
    def observation(self,limit=20):
        return view(self.db,self.scope,self.source,self.operator,limit=limit,now=100)
    def provision(self):
        for sql in (*QUEUE,CANDIDATE,PUBLICATION):self.db.execute(sql)
        p={**self.identity,'expires_at_epoch':200,'max_jobs':100,'max_parallel_jobs':12}
        counts={'expired_skipped':0,'enqueued':2,'capacity_blocked':0}
        self.db.execute('INSERT INTO stand_live_parser_queue VALUES(?,?,?,?,?,?,?,?,?,?)',(*self.key,canonical_json(p),content_digest(p),'x',2,0,canonical_json(counts)))
    def job(self,seq,st):
        oid=str(uuid4());binding={**self.identity,'observation_id':oid,'attempt':1};j={**binding,'state':st,'first_seq':seq,'expires_at_epoch':90 if seq==2 else 200,'reason':'claim_requires_review' if seq==2 else 'lexical_candidate_only'}
        self.db.execute('INSERT INTO stand_live_parser_job VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(*self.key,oid,1,1,st,seq,j['expires_at_epoch'],canonical_json(j),content_digest(j)))
        c={**binding,'state':st,'task_id':str(uuid4()),'reason':'secret-marker-xyz','trace':{'provider_calls_recorded':4,'raw_data':'secret-marker-xyz','witness_verified':True},'proof':{'capture_semantics_verified':False}}
        self.db.execute('INSERT INTO stand_live_raw_candidate VALUES(?,?,?,?,?,?,?,?,?)',(*self.key,oid,1,canonical_json(c),content_digest(c),'secret-marker-xyz'))
        if seq==1:
            v={**binding,'state':'provisional_published'}
            self.db.execute('INSERT INTO stand_live_provisional VALUES(?,?,?,?,?,?,?,?)',(*self.key,oid,1,canonical_json(v),content_digest(v)))
        return oid
    def test_owner_queue_rule_metadata_and_closed_tools(self):
        from ares_core.stand_owner_results import _queue
        from ares_core.domains import baseline_rules
        self.provision();oid=self.job(1,'staged')
        where=(*self.key,oid,1)
        raw=self.db.execute('SELECT receipt FROM stand_live_raw_candidate WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=?',where).fetchone()[0]
        v=json.loads(raw);rule=baseline_rules().to_dict()['parsers'][0]
        v['candidate_digest']=content_digest(rule)
        v['trace']['tools']=[
            {'tool':'parser.report_feedback','status':'success','feedback':{'category':'knowledge','blocking':True,'problem':'secret-marker-xyz'}},
            {'tool':'secret-marker-xyz','status':'secret-marker-xyz','reason':'secret-marker-xyz','args':{'raw':'secret-marker-xyz'}}]
        self.db.execute('UPDATE stand_live_raw_candidate SET receipt=?,digest=?,rule=? WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=?',
                        (canonical_json(v).decode(),content_digest(v),canonical_json(rule).decode(),*where))
        r=_queue(self.db,self.scope,self.source,self.operator,10,100)
        self.assertEqual(r['recent'][0]['candidate']['rule']['id'],rule['id'])
        tools=r['recent'][0]['candidate']['tool_trace']
        self.assertEqual(tools[0]['tool'],'parser.report_feedback')
        self.assertEqual(tools[0]['feedback'],{'category':'knowledge','blocking':True})
        self.assertEqual(tools[1]['tool'],'other')
        self.assertNotIn('secret-marker-xyz',json.dumps(r))
        self.assertFalse(r['semantic_validation_claim'])

    def test_scoped_counts_recent_expiry_and_no_raw(self):
        self.assertFalse(self.observation()['configured']);self.provision();self.job(1,'staged');oid=self.job(2,'needs_reconcile')
        v=self.observation(1);self.assertEqual(len(v['recent']),1);self.assertEqual(v['recent'][0]['observation_id'],oid);self.assertTrue(v['recent'][0]['expired_now'])
        self.assertEqual(v['job_states']['staged'],1);self.assertEqual(v['job_states']['needs_reconcile'],1);self.assertEqual(v['publication_states']['provisional_published'],1)
        self.assertNotIn('secret-marker-xyz',str(v));self.assertEqual(v['recent'][0]['candidate']['reason'],'other')
        self.assertFalse(view(self.db,self.scope,'foreign',self.operator,limit=1,now=100)['configured'])
    def test_corrupt_digest_closed(self):
        self.provision();oid=self.job(2,'needs_reconcile')
        self.db.execute("UPDATE stand_live_raw_candidate SET digest='bad' WHERE observation=?",(oid,))
        with self.assertRaises(InspectError):self.observation()
    def test_invalid_limit_fails(self):
        with self.assertRaises(InspectError):self.observation(0)

    def test_owner_cli_no_mutation(self):
        self.provision();self.job(2,'needs_reconcile')
        with TemporaryDirectory() as work:
            root=Path(work);root.chmod(0o700)
            config={'format':FORMAT,'scope':self.scope,'source':self.source,'operator_id':self.operator,'policy':asdict(_DEFAULT),'runtime_sha256':'0'*64}
            (root/CONFIG).write_bytes(canonical_json(config));(root/CONFIG).chmod(0o600)
            state=root/'state.db'
            self.db.commit();dst=sqlite3.connect(state)
            try:self.db.backup(dst)
            finally:dst.close()
            state.chmod(0o600)
            before={p.name:p.read_bytes() for p in root.iterdir()}
            cmd=[sys.executable,'-B','-m','ares_core.stand_live_inspect','--root',str(root),'--limit','1']
            got=subprocess.run(cmd,capture_output=True,check=True)
            data=json.loads(got.stdout);self.assertEqual(data['job_states']['needs_reconcile'],1);self.assertNotIn(b'secret-marker-xyz',got.stdout)
            self.assertEqual({p.name:p.read_bytes() for p in root.iterdir()},before)

    def test_owner_cli_reads_active_committed_wal(self):
        # This verifies the actual companion WAL reader (not immutable SQLite).
        self.provision();self.job(1,'staged');self.db.commit()
        with TemporaryDirectory() as work:
            root=Path(work);root.chmod(0o700)
            config={'format':FORMAT,'scope':self.scope,'source':self.source,'operator_id':self.operator,'policy':asdict(_DEFAULT),'runtime_sha256':'0'*64}
            (root/CONFIG).write_bytes(canonical_json(config));(root/CONFIG).chmod(0o600)
            state=root/'state.db';dst=sqlite3.connect(state)
            try:
                self.db.backup(dst);state.chmod(0o600)
                dst.execute('PRAGMA journal_mode=WAL');dst.execute('PRAGMA wal_autocheckpoint=0')
                dst.execute('UPDATE stand_live_parser_queue SET cursor=3');dst.commit()
                for suffix in ('-wal','-shm'):(root/('state.db'+suffix)).chmod(0o600)
                self.assertGreater((root/'state.db-wal').stat().st_size,0)
                data=subprocess.run([sys.executable,'-B','-m','ares_core.stand_live_inspect','--root',str(root)],capture_output=True,check=True)
                self.assertEqual(json.loads(data.stdout)['cursor'],3)
                self.assertEqual(json.loads(data.stdout)['job_states']['staged'],1)
                self.assertNotIn(b'secret-marker-xyz',data.stdout)
            finally:dst.close()
