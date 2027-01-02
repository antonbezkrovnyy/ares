import hashlib,json,time,subprocess,sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase,skipUnless,mock
from uuid import uuid4
from ares_core.contracts import canonical_json,content_digest,digest_bytes
from ares_core.domains import SOURCE,baseline_examples,baseline_rules
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.fixture_ingress import FixtureIngress,FixtureApproval
from ares_core.stand_family_evidence import FamilyEvidenceJournal,POLICY,QUOTAS,_lane
from ares_core.stand_learning import LearningError
from ares_core.parser_controls import evaluate_parser
from ares_core.compiler import compile_parser_preview

def uid():return str(uuid4())
def wire(v):
    body=canonical_json(v);return body,hashlib.sha256(body).hexdigest()
@skipUnless(runtime_binary(),'actual native Rust required')
class FamilyEvidenceTests(TestCase):
    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup);self.folder=Path(t.name);self.root=self.folder/'stand';self.input=self.folder/'input';self.input.mkdir();self.binary=runtime_binary()
        with RuntimeStand.create(self.root,SOURCE,demo_profile=True,runtime_binary=self.binary) as s:
            self.pin=s.admit_native(baseline_rules(),[{**r,'scope':s.scope} for r in baseline_examples()]);s.activate_native(self.pin['bundle_id'],None,uid())
            self.policy={'format':POLICY,'scope':s.scope,'source':s.source,'operator_id':s.operator_id,'classification':'synthetic_fixture','expires_at_epoch':int(time.time())+600,'discriminator_key':'family','required_fields':{'reading':'integer','marker':'string'},'optional_fields':{'detail':'scalar'},'partition_seed':'a'*64,'partition_weights':{'training':1,'validation':1,'blind':1},'quotas':dict.fromkeys(QUOTAS,1),'max_families':2,'max_samples_per_family':12}
    def open(self):return RuntimeStand.open(self.root,runtime_binary=self.binary)
    def approve(self,s):return FamilyEvidenceJournal(s).install(*wire(self.policy),authorize=True)
    def frames(self,family):
        rows=[];i=0
        for lane in ('training','validation','blind'):
            for boundary in (False,True):
                while True:
                    obj={'family':family,'reading':i,'marker':'private-marker-'+str(i)};i+=1
                    if not boundary:obj['detail']=None if lane=='blind' else 'detail'
                    raw=canonical_json(obj).decode()
                    if _lane(self.policy,digest_bytes(raw.encode()))==lane:break
                rows.append(raw)
        return rows
    def upload(self,s,rows):
        body=('\n'.join(rows)+'\n').encode();name=uid()+'.txt';(self.input/name).write_bytes(body)
        a=FixtureApproval(s.scope,s.source,uid(),s.operator_id,hashlib.sha256(body).hexdigest(),'synthetic_fixture',True,len(body),len(rows))
        return FixtureIngress(s.root/'fixture-uploads.db',self.input,s.flow,scope=s.scope,source=s.source,operator_id=s.operator_id).ingest_file(a,name)
    def test_new_family_frozen_evidence_no_model_no_raw_journal(self):
        family='new-'+uid();other='other-'+uid();a=self.frames(family);b=self.frames(other)
        with self.open() as s:
            j=FamilyEvidenceJournal(s);self.assertFalse(j.status()['enabled']);self.approve(s)
            self.upload(s,a+b+[a[0],'{"family":"x","reading":1,"reading":2,"marker":"dup"}'])
            # Unapproved synthetic bytes are not discovered as trusted evidence.
            s.ingest(uid(),0,canonical_json({'family':family,'reading':999,'marker':'unapproved'}).decode())
            st=j.tick(limit=64);self.assertEqual(st['counters']['classified'],12,st);self.assertEqual(st['counters']['duplicate_content'],1,st);self.assertEqual(st['counters']['unapproved_origin'],1,st);self.assertEqual(st['counters']['unsupported'],1,st)
            target=j._family(self.policy,content_digest(self.policy),self.pin,family)
            fr=j.freeze(target,authorize=True);self.assertEqual(fr['state'],'frozen',fr);self.assertEqual(fr['rows'],7)
            md=fr['manifest_digest']
            with s.session.atomic() as db:
                text=' '.join(str(tuple(r)) for table in ('stand_family_policy','stand_family_generation','stand_family_sample') for r in db.execute('SELECT * FROM '+table))
                for raw in a+b:self.assertNotIn(raw,text)
                self.assertNotIn('private-marker',text);self.assertNotIn(family,text)
                table=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='f04_call'").fetchone()
                self.assertTrue(table is None or db.execute('SELECT count(*) FROM f04_call').fetchone()[0]==0)
                self.assertEqual(db.execute('SELECT count(*) FROM k06_work').fetchone()[0],0)
        with self.open() as s:
            j=FamilyEvidenceJournal(s);self.assertEqual(j.freeze(target,authorize=True)['manifest_digest'],md)
            got=j.materialize(target,md,authorize=True)
            all_raw=got['training']+[r['raw'] for r in got['controls']+got['blind_controls']];self.assertEqual(len(set(all_raw)),7)
            self.assertEqual({r['category'] for r in got['controls']},{'positive','negative','boundary'});self.assertEqual({r['category'] for r in got['blind_controls']},{'positive','negative','boundary'})
            # Test independent decoded labels against actual parser engine and native Rust; candidate created only in test, no learned claim.
            rule={'format':'ares.parser/1.0.0','id':'synthetic.new.family','version':'1.0.0','source':SOURCE,'capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'family':family},'captures':[{'name':k,'key':k,'required':k in self.policy['required_fields']} for k in sorted(set(self.policy['required_fields'])|set(self.policy['optional_fields']))]}
            peers=baseline_rules().to_dict()['parsers'];self.assertTrue(evaluate_parser(rule,got['controls'],competing_rules=peers)['passed']);self.assertTrue(evaluate_parser(rule,got['blind_controls'],competing_rules=peers)['passed'])
            artifact=self.folder/'preview.json';artifact.write_bytes(canonical_json(compile_parser_preview([*peers,rule])))
            controls=got['controls']+got['blind_controls'];records=[{'raw':r['raw'],'source':SOURCE,'scope':s.scope,'observation_id':uid()} for r in controls]
            cp=subprocess.run([str(self.binary),'parse-preview',str(artifact)],input=canonical_json(records),capture_output=True,timeout=60,check=True)
            observed=json.loads(cp.stdout)
            self.assertEqual(len(observed),len(controls))
            for row,actual in zip(controls,observed):
                if row['expected']['outcome']=='candidate_rejected':self.assertEqual(actual['outcome'],'unknown_format')
                else:self.assertEqual(actual['captures'],row['expected']['captures']);self.assertEqual(actual['outcome'],'unique_match')
            self.assertEqual(s.active_pin(),self.pin)
            self.upload(s,[canonical_json({'family':family,'reading':123456,'marker':'later-evidence'}).decode()])
            self.assertEqual(j.tick(limit=64)['counters']['after_freeze'],1)
            self.assertEqual(j.materialize(target,md,authorize=True),got)
            with mock.patch.object(s.flow,'_now',return_value=s.flow._now()+s.policy.ttl_seconds+1):
                with self.assertRaisesRegex(LearningError,'family_evidence_unavailable'):j.materialize(target,md,authorize=True)
                expired=next(f for f in j.status()['families'] if f['family']==target)
                self.assertEqual(expired['within_deadline'],0)
                self.assertGreater(expired['expired_by_deadline'],0)
            self.assertEqual(j.freeze(target,authorize=True)['manifest_digest'],md)
    def test_capacity_stops_before_unrepresented_family(self):
        vals=['new-'+uid() for _ in range(3)]
        with self.open() as s:
            j=FamilyEvidenceJournal(s);self.approve(s)
            self.upload(s,[self.frames(v)[0] for v in vals]);first=j.tick(limit=64);self.assertEqual(first['counters']['classified'],2);self.assertEqual(first['counters']['capacity_blocked'],1)
            second=j.tick(limit=64);self.assertEqual(second['cursor'],first['cursor']);self.assertEqual(second['counters']['classified'],2);self.assertEqual(second['counters']['capacity_blocked'],2)
            self.assertEqual(s.active_pin(),self.pin)
    def test_insufficient_evidence_and_policy_scope(self):
        with self.open() as s:
            j=FamilyEvidenceJournal(s)
            with self.assertRaises(LearningError):j.install(*wire({**self.policy,'source':'wrong'}),authorize=True)
            self.approve(s);v='new-'+uid();self.upload(s,self.frames(v));j.tick(limit=64)
            family=j._family(self.policy,content_digest(self.policy),self.pin,v);r=j.freeze(family,authorize=True);self.assertEqual(r['state'],'collecting');self.assertIn('negative',r['missing_role'])
            with self.assertRaises(LearningError):j.materialize(family,'a'*64,authorize=True)
    def test_cli_approval_freeze_receipt_and_revocation_never_output_raw(self):
        family='new-'+uid();other='other-'+uid()
        with self.open() as s:self.upload(s,self.frames(family)+self.frames(other))
        policy=self.folder/'policy.json';body,sha=wire(self.policy);policy.write_bytes(body);policy.chmod(0o600)
        def cli(*args,code=0):
            p=subprocess.run([sys.executable,'-m','ares_core.stand_family_evidence','--root',str(self.root),'--runtime',str(self.binary),*args],capture_output=True,timeout=30)
            self.assertEqual(p.returncode,code,p.stdout)
            self.assertNotIn(b'private-marker',p.stdout+p.stderr);self.assertNotIn(family.encode(),p.stdout+p.stderr)
            return json.loads(p.stdout)
        self.assertFalse(cli('status')['enabled'])
        cli('approve','--policy',str(policy),'--sha256',sha,code=1)
        self.assertTrue(cli('approve','--policy',str(policy),'--sha256',sha,'--approve-synthetic-family-discovery')['enabled'])
        st=cli('tick','--limit','64');self.assertEqual(st['counters']['classified'],12)
        with self.open() as s:target=FamilyEvidenceJournal(s)._family(self.policy,content_digest(self.policy),self.pin,family)
        cli('freeze','--family',target,code=1)
        receipt=cli('freeze','--family',target,'--approve-independent-freeze');self.assertEqual(receipt['rows'],7)
        self.assertFalse(cli('revoke','--approve')['enabled'])
        self.assertFalse(cli('tick','--limit','64')['enabled'])
        with self.open() as s:
            with self.assertRaisesRegex(LearningError,'family_policy_inactive'):
                FamilyEvidenceJournal(s).materialize(target,receipt['manifest_digest'],authorize=True)
