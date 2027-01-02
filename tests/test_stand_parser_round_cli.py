"""Owner CLI independent synthetic material, actual native and fake NeuralDeep SSE."""
from contextlib import redirect_stdout,redirect_stderr
from dataclasses import asdict
import io,ssl
from unittest import TestCase,skipUnless,mock
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core.experiment_admission import CONFIRMED_CHAT_PLAN
from ares_core.f07_pilot import runtime_binary
from ares_core.stand_parser_round import ParserRound,POLICY
from ares_core.stand_parser_round_cli import main,ENDPOINT,MODEL
from ares_core.provider_egress_gate import FORMAT as EGRESS
from ares_core.provider_https_transport import FORMAT as HTTPS
from ares_core.research_trace import SCALABLE_VERSION,decrypt_owner
from ares_core.cisco_independent_teaching import output,material
from ares_core.research_gateway import _script_rule
from test_cisco_independent_teaching import SEED,rule
from test_provider_https_transport import chunk,wire as sse
import test_stand_family_evidence as fixture
from test_stand_family_evidence import uid,wire

@skipUnless(runtime_binary(),'actual native Rust required')
class ReviewedCLIIntegrationTests(TestCase):
    setUp=fixture.FamilyEvidenceTests.setUp;open=fixture.FamilyEvidenceTests.open;upload=fixture.FamilyEvidenceTests.upload
    def test_independent_explicit_cli_fake_neuraldeep_and_encrypted_feedback(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        family='asa-106023-numbered-hostless';material_root=self.folder/'independent';manifest=output(material_root,SEED,approve=True);d=material(SEED)[family]
        posts=[];expiration=self.policy['expires_at_epoch'];secret=self.folder/'provider-secret';secret.mkdir(mode=0o700);version=uid();key='fixture-only-cli-key';path=secret/(version+'.key');path.write_text(key+'\n');path.chmod(0o600)
        private=rsa.generate_private_key(public_exponent=65537,key_size=3072);public=private.public_key();pem=public.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo);fingerprint=digest_bytes(public.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo));pubkey=self.folder/'recipient.pem';pubkey.write_bytes(pem);pubkey.chmod(0o600);encrypted=self.folder/'owner-trace.enc.json'
        def doc(name,value):
            body,sha=wire(value);p=self.folder/name;p.write_bytes(body);p.chmod(0o600);return str(p),sha
        with self.open() as s:
            rounds=ParserRound(s)
            # Actual pre-existing scripted account: six settled local calls and
            # a seventh UNKNOWN, no release/no redispatch, same stand tenant.
            legacy=material(SEED)['asa-106100-interval-hostless'];o=self.upload(s,[legacy['training'][0]])['rows'][0]['observation_id'];s.collect();lf=s.feedback(o,1)
            legacy_plan={'format':POLICY,**rounds.identity,'classification':'synthetic_fixture','previous_pin':rounds.active_parser_pin(),'representative':{'observation_id':o,'attempt':1,'input_sha256':digest_bytes(legacy['training'][0].encode()),'feedback_ref':lf['feedback_ref']},'rule_id':'legacy.script.unknown','training':legacy['training'],'controls':legacy['controls'],'blind_controls':legacy['blind_controls'],'owner_contract':legacy['owner_contract'],'budget':{'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':300},'shared_quota':{'max_concurrent':1,'max_calls':8,'max_input_tokens':8*65536,'max_output_tokens':8*2048,'max_cost':{'currency':'USD','amount':'0'}},'expires_at_epoch':expiration}
            old_rid=rounds.approve(*wire(legacy_plan),authorize=True)['receipt']['round_id'];rounds.prepare(old_rid,authorize=True);old_calls=[]
            def old_decider(view):
                i=len(old_calls);old_calls.append(i)
                if i<3:return {'action':'tool','tool_id':'parser.probe','args':{'sample':i}}
                if i==3:return {'action':'report_feedback','tool_id':'parser.report_feedback','args':{'slot':0,'category':'evidence','problem':'insufficient_evidence','remedy':'supply_examples','blocking':False,'evidence':'observation'},'feedback':{'problem':'Old fixture requires evidence.','requested':'Please retain the old control.'}}
                if i==4:return {'action':'tool','tool_id':'parser.list_open_feedback','args':{'after':0,'limit':1}}
                if i==5:return {'action':'tool','tool_id':'parser.get_feedback','args':{'feedback_slot':1}}
                raise RuntimeError('intentional synthetic prior unknown')
            old=rounds.run(old_rid,old_decider,authorize=True)['receipt'];self.assertEqual(old['state'],'needs_reconcile',old);self.assertEqual(len(old_calls),7)
            with s.session.atomic() as db:
                before=[dict(r) for r in db.execute('SELECT * FROM f04_call ORDER BY scope,call_id')];self.assertEqual(sorted(r['state'] for r in before),['settled']*6+['unknown'])
                legacy_caps=[dict(r) for r in db.execute("SELECT * FROM f04_limit WHERE dimension='provider' OR dimension='payer' ORDER BY dimension,bucket")]
            u=self.upload(s,[d['training'][0]]);oid=u['rows'][0]['observation_id'];s.collect();f=s.feedback(oid,1)
            quota={'max_concurrent':12,'max_calls':20,'max_input_tokens':20*138000,'max_output_tokens':20*16384,'max_cost':{'currency':'USD','amount':'0'}}
            plan={'format':POLICY,**rounds.identity,'classification':'synthetic_fixture','previous_pin':rounds.active_parser_pin(),'representative':{'observation_id':oid,'attempt':1,'input_sha256':digest_bytes(d['training'][0].encode()),'feedback_ref':f['feedback_ref']},'rule_id':'independent.rare.numbered','training':d['training'],'controls':d['controls'],'blind_controls':d['blind_controls'],'owner_contract':d['owner_contract'],'budget':{'model_calls':8,'tool_calls':16,'max_steps':20,'max_input_tokens':121616,'max_output_tokens':16384,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':300},'shared_quota':quota,'expires_at_epoch':expiration,'transport':'approved_https_independent'}
            egress={'format':EGRESS,**rounds.identity,'account_id':uid(),'endpoint':ENDPOINT,'model':MODEL,'payer':'customer','route_kind':'customer_provider','classification':'synthetic_fixture','secret_version':version,'expires_at_ms':expiration*1000,'plan':asdict(CONFIRMED_CHAT_PLAN),'max_handoffs':quota['max_calls'],'max_input_total':quota['max_input_tokens'],'max_output_total':quota['max_output_tokens'],'max_cost':quota['max_cost'],'max_call_cost':quota['max_cost'],'input_rate':'0','output_rate':'0','included_plan_authorized':True}
        https={**{k:egress[k] for k in ('scope','source','operator_id','account_id','endpoint','model','payer','route_kind','classification','secret_version','expires_at_ms')},'format':HTTPS,'policy_digest':content_digest(egress),'streaming':True,'temperature':0,'completion_token_field':'max_tokens','timeout_seconds':5,'max_response_wire_bytes':262144,'max_key_bytes':128,'supported_rule_formats':['ares.parser/1.0.0'],'domain':'parser'}
        ep,es=doc('egress.json',egress);hp,hs=doc('https.json',https);pp,ps=doc('plan.json',plan)
        base=['--root',str(self.root),'--material-root',str(material_root),'--runtime',str(self.binary)]
        def cli(*args,ok=True):
            out=io.StringIO();err=io.StringIO()
            with redirect_stdout(out),redirect_stderr(err):rc=main([*base,*args])
            self.assertEqual(rc,0 if ok else 1,out.getvalue());self.assertEqual(err.getvalue(),'');self.assertNotIn(key,out.getvalue())
            for raw in d['training']+[x['raw'] for x in d['controls']+d['blind_controls']]:self.assertNotIn(raw,out.getvalue())
            return load_json(out.getvalue())
        cli('install-route','--egress-policy',ep,'--egress-sha256',es,'--https-approval',hp,'--https-sha256',hs,'--approve-owner-route')
        transition=self.folder/'tenant-transition.json';draft_transition=cli('draft-tenant-quota-transition','--output',str(transition));self.assertEqual(draft_transition['existing_accounting']['states'],{'settled':6,'unknown':1});self.assertEqual(draft_transition['existing_accounting']['accounted_calls'],7);self.assertEqual(draft_transition['existing_accounting']['reserved_slots'],1);self.assertEqual(draft_transition['new_tenant_limits']['max_calls'],28)
        cli('approve-tenant-quota-transition','--policy',str(transition),'--sha256',draft_transition['sha256'],ok=False)
        receipt=cli('approve-tenant-quota-transition','--policy',str(transition),'--sha256',draft_transition['sha256'],'--approve-cumulative-tenant-limit-transition');self.assertEqual(receipt['preserved_states'],{'settled':6,'unknown':1});self.assertEqual(receipt['new_revision'],2)
        self.assertEqual(cli('approve-tenant-quota-transition','--policy',str(transition),'--sha256',draft_transition['sha256'],'--approve-cumulative-tenant-limit-transition'),receipt)
        with self.open() as s:
            with s.session.atomic() as db:
                self.assertEqual([dict(r) for r in db.execute('SELECT * FROM f04_call ORDER BY scope,call_id')],before)
                for old_cap in legacy_caps:self.assertEqual(dict(db.execute('SELECT * FROM f04_limit WHERE installation=? AND dimension=? AND bucket=?',(old_cap['installation'],old_cap['dimension'],old_cap['bucket'])).fetchone()),old_cap)
        approved=cli('approve-round','--plan',pp,'--sha256',ps,'--approve-reviewed-parser-plan');rid=approved['receipt']['round_id']
        cli('prepare','--round-id',rid,'--approve-local-task');mat=self.folder/'material.json';draft=cli('draft-material','--round-id',rid,'--family',family,'--output',str(mat));self.assertFalse(draft['owner_egress_approval']);self.assertEqual(draft['classification'],'independently_authored_synthetic_teaching')
        cli('approve-material','--round-id',rid,'--material',str(mat),'--sha256',draft['material_sha256'],'--approve-projected-or-independent-teaching')
        cli('run','--round-id',rid,'--secret-directory',str(secret),ok=False)
        def factory(host,port,**kw):
            self.assertEqual(host,'api.neuraldeep.ru');self.assertTrue(kw['context'].check_hostname);self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED)
            c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;r=mock.Mock();r.status=200;r.length=0;r.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=r
            def send(method,path,body,headers):
                self.assertEqual((method,path),('POST','/v1/chat/completions'));self.assertEqual(headers['Authorization'],'Bearer '+key)
                payload=load_json(body);self.assertEqual(payload['temperature'],0);self.assertEqual(payload['max_tokens'],16384);self.assertNotIn('max_completion_tokens',payload);self.assertTrue(payload['stream'])
                for x in d['controls']+d['blind_controls']:self.assertNotIn(canonical_json(x['raw']),body)
                v=load_json(payload['messages'][1]['content']);h=v['history'];posts.append(digest_bytes(body))
                if not h:decision={'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
                elif h[-1]['tool_id']=='parser.probe':
                    self.assertIn(h[-1]['observation']['material']['sample'],d['training']);decision={'action':'report_feedback','tool_id':'parser.report_feedback','args':{'slot':0,'category':'evidence','problem':'insufficient_evidence','remedy':'supply_examples','blocking':False,'evidence':'observation'},'feedback':{'problem':'Independent boundary check needed.','requested':'Please retain the boundary example.'}}
                elif h[-1]['tool_id']=='parser.report_feedback':decision={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(rule(family),{'view':{'domain':'parser'}})}
                elif h[-1]['tool_id']=='parser.draft':decision={'action':'tool','tool_id':'parser.evaluate','args':{'target':'draft','slot':0}}
                else:self.assertEqual(h[-1]['tool_id'],'parser.evaluate');self.assertTrue(h[-1]['observation']['data']['passed']);decision={'action':'finish','slot':0}
                text=canonical_json({'decision':decision}).decode();r.read1.side_effect=io.BytesIO(sse([chunk(MODEL,delta={'role':'assistant','content':text}),chunk(MODEL,finish='stop'),chunk(MODEL,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
            c.request.side_effect=send;return c
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no network')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            result=cli('run','--round-id',rid,'--secret-directory',str(secret),'--approve-neuraldeep-dispatch','--owner-trace-key',str(pubkey),'--owner-trace-fingerprint',fingerprint,'--encrypted-trace-output',str(encrypted))
            self.assertEqual(result['receipt']['state'],'staged',result);self.assertTrue(result['encrypted_owner_trace']);self.assertEqual(len(posts),5)
        self.assertNotIn(b'Independent boundary check',encrypted.read_bytes());outer=load_json(encrypted.read_bytes());static={'version':SCALABLE_VERSION,'profile':'ares.cisco.owner-only/1'};owner=decrypt_owner(outer,static,private,fingerprint)
        self.assertEqual(owner['format'],'ares.cisco.owner-trace/1');inner=decrypt_owner(owner['trace_owner'],owner['trace_public'],private,fingerprint);self.assertEqual(len(inner['explicit_feedback']),1)
        self.assertEqual(cli('publish','--round-id',rid,'--approve-local-parser-overlay')['receipt']['state'],'assembled');self.assertEqual(cli('activate','--round-id',rid,'--approve-local-parser-overlay')['receipt']['state'],'active')
        with self.open() as s:
            with s.session.atomic() as db:
                old_rows=[dict(r) for r in db.execute('SELECT * FROM f04_call WHERE task_id=? ORDER BY scope,call_id',(old['task_id'],))];self.assertEqual(old_rows,before)
                self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='unknown'").fetchone()[0],1)
                self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='settled'").fetchone()[0],11)
            self.assertEqual(s.active_pin(),self.pin);r=ParserRound(s).parse_active([{'scope':s.scope,'source':s.source,'observation_id':uid(),'raw':d['blind_controls'][0]['raw']}]);self.assertEqual(r['rows'][0]['captures'],d['blind_controls'][0]['expected']['captures'])
