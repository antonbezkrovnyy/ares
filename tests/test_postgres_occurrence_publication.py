"""Actual PG + Rust + fake HTTPS lexical candidate, PG publication and F07 cache."""
import os,io,ssl,json,time,unittest
from unittest import mock
from ares_core.contracts import canonical_json,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.postgres_control_binding import configure,verify_binding
from ares_core.postgres_f07_bridge import scan_once
from ares_core.postgres_live_https import provision,run_claim,current_route
from ares_core.postgres_lexical_candidate import PostgreSQLLexicalCandidates
from ares_core.postgres_overlay_registry import PostgreSQLProvisionalPublisher
from ares_core.runtime_ingress_stand import RuntimeIngressStand
from ares_core import runtime_live_origin as origin
from test_stand_delivery_horizon import event,now
from ares_core.postgres import PostgreSQLStateStore
from ares_core.state import StateError
from ares_core.research_gateway import _script_rule
from test_provider_https_transport import chunk,wire as sse
import test_postgres_occurrence_control as fixture
DSN=os.environ.get('ARES_TEST_POSTGRES_DSN')

@unittest.skipUnless(DSN and runtime_binary(),'actual PostgreSQL and Rust required')
class PublicationPostgres(unittest.TestCase):
    def test_actual_stage_publish_cache_and_known_preview(self):
        self._actual_review(disagree=False)
    def test_actual_independent_reviewer_disagreement_is_not_promotion(self):
        self._actual_review(disagree=True)
    def _actual_review(self,disagree):
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission');self.addCleanup(f.doCleanups);f.setUp()
        configure(f.root,f.store,**f.kw)
        self.raw=canonical_json({'kind':'pg-live-wire','sensor':'isolated-private-sample','reading':17}).decode();raw=self.raw;model='qwen4-unlim-xl';src=f.f.policy['source'];posts=[]
        f.send(raw.encode());self.assertEqual(scan_once(f.root,f.store)['processed'],1)
        with self.assertRaises((StateError,ValueError)):current_route(f.root,f.store)
        expiry=f.f.policy['expires_at_epoch'];p=provision(f.root,f.store,b'pg-fixture-key',timeout=5,expires_at_epoch=expiry,max_provider_handoffs=16,authorize=True)
        self.assertEqual(p,provision(f.root,f.store,b'pg-fixture-key',timeout=5,expires_at_epoch=expiry,max_provider_handoffs=16,authorize=True))
        _,_,q=verify_binding(f.root,f.store);claim=q.claim(fixture.uid(),lease_seconds=55,authorize=True)
        budget={'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':55}
        def factory(host,port,**kw):
            self.assertEqual(host,'api.neuraldeep.ru');self.assertEqual(kw['context'].verify_mode,ssl.CERT_REQUIRED);c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=response
            def send(method,path,body,headers):
                self.assertEqual((method,path),('POST','/v1/chat/completions'));payload=load_json(body);self.assertEqual(headers['Authorization'],'Bearer pg-fixture-key');self.assertEqual(payload['max_tokens'],2048);self.assertIn('LIVE LEXICAL CANDIDATE ONLY',payload['messages'][0]['content']);v=load_json(payload['messages'][1]['content']);h=v['history'];posts.append(v['task_id'])
                if not h:self.assertNotIn(raw.encode(),body);decision={'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
                elif h[-1]['tool_id']=='parser.probe':
                    sample=h[-1]['observation']['material']['sample'];self.assertEqual(sample,raw);decision={'action':'report_feedback','tool_id':'parser.report_feedback','args':{'slot':0,'category':'evidence','problem':'insufficient_evidence','remedy':'supply_examples','blocking':False,'evidence':'observation'},'feedback':{'problem':'Only one occurrence is available.','requested':'Independent structural generalization remains unverified.'}}
                elif h[-1]['tool_id']=='parser.report_feedback':
                    observed=json.loads(next(a['observation']['material']['sample'] for a in h if a['tool_id']=='parser.probe'));native={'format':'ares.parser/1.0.0','id':'ignored','source':src,'version':'1.0.0','capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':observed['kind']},'captures':[{'name':k,'key':k,'required':True} for k in ('sensor','reading')]};decision={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(native,{'view':{'domain':'parser'}})}
                elif h[-1]['tool_id']=='parser.draft':decision={'action':'tool','tool_id':'parser.run','args':{'target':'draft','slot':0,'sample':0}}
                else:self.assertEqual(h[-1]['tool_id'],'parser.run');self.assertEqual(h[-1]['observation']['data']['outcome'],'unique_match');decision={'action':'finish','slot':0}
                response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
            c.request.side_effect=send;return c
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            receipt=run_claim(f.root,f.store,claim,budget,authorize=True)
        self.assertEqual(len(posts),5);self.assertEqual(receipt['proof']['passed'],True);self.assertEqual(receipt['proof']['capture_semantics_verified'],False);self.assertEqual(q.status()['counts'],{'staged':1})
        self.assertEqual(PostgreSQLLexicalCandidates(q).get(claim['observation'])['receipt'],receipt)
        self.assertEqual(f.local_business_counts(),(0,0,0,0));self.assertNotIn(raw,str(receipt));self.assertNotIn('isolated-private-sample',str(receipt))
        with q.session._native_occurrence_atomic() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],5)
            self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='settled'").fetchone()[0],5)
            for table in ('provider_egress_binding','provider_egress_handoff','p3_candidate','f04_call'):
                self.assertNotIn('isolated-private-sample',str(db.execute('SELECT * FROM '+table).fetchall()))

        publisher=PostgreSQLProvisionalPublisher(q)
        op=fixture.uid()
        published=publisher.publish(f.root,f.store,claim['observation'],op,authorize=True)
        self.assertEqual(published['state'],'provisional_published',published)
        self.assertFalse(published['runtime_exported'])
        from ares_core.postgres_independent_evidence import PostgreSQLIndependentEvidence
        independent=PostgreSQLIndependentEvidence(q);seed=independent.get(claim['observation'])
        self.assertEqual(seed['state'],'awaiting_independent_evidence');self.assertEqual(seed['proposer_task_id'],receipt['task_id']);self.assertIsNone(seed['reviewer_task_id']);self.assertFalse(seed['capture_semantics_verified']);self.assertFalse(seed['normalization_authority'])
        self.assertEqual(independent.status()['pending_independent_review'],1)
        self.assertEqual(publisher.publish(f.root,f.store,claim['observation'],op,authorize=True),published)
        exported=publisher.export(f.root,authorize=True)
        self.assertEqual(publisher.export(f.root,authorize=True),exported)
        self.assertFalse(exported['runtime_applied'])
        # F07 attaches to PG-exported full artifact without a PG connection.
        with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
            binding=origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,f.f.pd,'a'*64)
            delivery=event(now(),raw.encode())
            got=ingress.ingest_bytes(delivery['id'],0,raw.encode(),delivery_time_ms=delivery['received_at_ms'],live_context=binding)
            self.assertTrue(got['ack'])
            self.assertEqual(got['parser_stage']['state'],'unique_match')
            self.assertEqual(got['parser_stage']['overlay_id'],published['pin']['overlay_id'])
            self.assertEqual(got['outcome'],'unknown_format') # provisional is not normalized
        self.assertEqual(scan_once(f.root,f.store)['processed'],1)
        stats=independent.status();self.assertEqual(stats['observed_unique_previews'],1);self.assertEqual(stats['observations_distinct_from_teaching_content'],0)
        # Distinct later observations are actual native matches, but the parser
        # does not get to manufacture their semantic expectations. Repeated
        # content remains two occurrences yet only one distinct evidence value.
        changed=canonical_json({'kind':'pg-live-wire','sensor':'independent-later-value','reading':99})
        f.send(changed,changed);self.assertEqual(scan_once(f.root,f.store)['processed'],2)
        stats=independent.status();self.assertEqual(stats['observed_unique_previews'],3);self.assertEqual(stats['observations_distinct_from_teaching_content'],2);self.assertEqual(stats['distinct_observed_content_within_deadline'],1);self.assertEqual(stats['independently_verified_semantics'],0);self.assertEqual(stats['reviewer_tasks_requested'],1);self.assertEqual(stats['reviewer_tasks_started'],0);self.assertFalse(stats['normalization_authority']);self.assertFalse(stats['taxonomy_authority'])
        self.assertEqual(q.status()['counts'],{'staged':1})
        review_task,task=independent.request(receipt['task_id']);self.assertEqual(task['state'],'REQUESTED');self.assertEqual(task['kind'],'parser.independent-review');self.assertNotEqual(task['task_id'],receipt['task_id']);self.assertEqual(task['input_refs'],[review_task['feedback_ref']]);self.assertNotEqual(task['input_refs'],q.session.get_task(receipt['task_id'])['input_refs']);self.assertEqual(task['trigger_ref'],review_task['feedback_ref']);self.assertFalse(review_task['external_dispatch_authority'])
        with q.session._native_occurrence_atomic() as db:
            evidence=db.execute('SELECT body FROM p4_observed_evidence ORDER BY observation').fetchall();self.assertEqual(len(evidence),3)
            self.assertTrue(all(load_json(x[0])['expected_capture_semantics'] is None for x in evidence));self.assertNotIn('independent-later-value',str(evidence));self.assertNotIn('isolated-private-sample',str(evidence));self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],5)
        self.assertEqual(f.local_business_counts(),(0,0,0,0))
        from ares_core.postgres_independent_review import approve_route,run_review,pending_reviews,POLICY as REVIEW_POLICY
        from ares_core.contracts import content_digest,digest_bytes
        _,_,_,ep,ha,approval=current_route(f.root,f.store)
        plan={'format':REVIEW_POLICY,'scope':q.scope,'stream':q.stream,'source':q.source,'operator_id':q.operator,'parent_policy_digest':content_digest(ep),'parent_https_digest':approval,'expires_at_epoch':expiry,'independent_raw_review_authorized':True};body=canonical_json(plan)
        with self.assertRaises((ValueError,StateError)):approve_route(f.root,f.store,body,digest_bytes(body),authorize=False)
        self.assertEqual(pending_reviews(f.root,f.store,limit=1),(None,[]));apr=approve_route(f.root,f.store,body,digest_bytes(body),authorize=True);self.assertEqual(pending_reviews(f.root,f.store,limit=1),(apr['review_policy_digest'],[receipt['task_id']]));review_posts=[]
        def reviewer_peer(host,port,**kw):
            c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=response
            def send(method,path,body,headers):
                self.assertEqual(headers['Authorization'],'Bearer pg-fixture-key');self.assertNotIn(b'isolated-private-sample',body);self.assertNotIn(receipt['task_id'].encode(),body);self.assertNotIn(receipt['candidate_digest'].encode(),body);payload=load_json(body);self.assertIn('INDEPENDENT REVIEW',payload['messages'][0]['content']);v=load_json(payload['messages'][1]['content']);h=v['history'];review_posts.append(v['task_id'])
                if not h:self.assertNotIn(b'independent-later-value',body);decision={'action':'tool','tool_id':'parser.probe','args':{'sample':0}}
                elif h[-1]['tool_id']=='parser.probe':
                    sample=h[-1]['observation']['material']['sample'];self.assertEqual(sample.encode(),changed);observed=json.loads(sample);native={'format':'ares.parser/1.0.0','id':'ignored','source':src,'version':'1.0.0','capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':observed['kind']},'captures':[{'name':('device' if disagree and k=='sensor' else k),'key':k,'required':True} for k in ('sensor','reading')]};decision={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(native,{'view':{'domain':'parser'}})}
                elif h[-1]['tool_id']=='parser.draft':decision={'action':'tool','tool_id':'parser.run','args':{'target':'draft','slot':0,'sample':0}}
                else:self.assertEqual(h[-1]['tool_id'],'parser.run');decision={'action':'finish','slot':0}
                response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
            c.request.side_effect=send;return c
        from ares_core.stand_pg_live_compose import run as live_run
        from threading import Event
        def store_factory():return PostgreSQLStateStore(DSN,schema=f.schema)
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=reviewer_peer),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
            service=live_run(f.root,store_factory,budget,parallel=1,poll_seconds=1,stop=Event(),runtime=runtime_binary(),authorize=True,authorize_review=True,once=True)
        self.assertEqual(service['independent_reviews_this_run'],1,service);self.assertEqual(service['independent_review_uncertain_this_run'],0)
        review_result=run_review(f.root,f.store,receipt['task_id'],budget,review_policy_digest=apr['review_policy_digest'],authorize=True)
        self.assertEqual(review_result['state'],'reviewed',review_result);self.assertEqual(review_result['verdict'],'disagree' if disagree else 'agree',review_result);self.assertFalse(review_result['capture_semantics_verified']);self.assertFalse(review_result['normalization_authority']);self.assertEqual(review_posts,[task['task_id']]*4);self.assertEqual(q.session.get_task(task['task_id'])['state'],'SUCCEEDED')
        self.assertEqual(run_review(f.root,f.store,receipt['task_id'],budget,review_policy_digest=apr['review_policy_digest'],authorize=True),review_result);self.assertEqual(pending_reviews(f.root,f.store,limit=1),(apr['review_policy_digest'],[]))
        with q.session._native_occurrence_atomic() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],9)
            self.assertNotIn('independent-later-value',str(db.execute('SELECT * FROM p4_review_execution').fetchall()))
        from ares_core.postgres_provisional_normalization import _request as norm_request,approve_route as approve_draft,run_draft,pending_drafts,POLICY as DRAFT_POLICY
        with q.session._native_occurrence_atomic() as db:norm=norm_request(db,q,receipt['task_id'])
        if disagree:self.assertIsNone(norm)
        else:
            nr,nt=norm;self.assertEqual(nt['state'],'REQUESTED');self.assertEqual(nt['owner_domain'],'normalization');self.assertEqual(nt['kind'],'normalization.provisional-draft');self.assertFalse(nr['semantic_ground_truth_verified']);self.assertFalse(nr['publication_authority'])
            from ares_core.stand_downstream_https import approve_domain,FORMAT as DERIVED
            _,_,gate,ep,ha,approval=current_route(f.root,f.store)
            dp={'format':DERIVED,**gate.identity,'domain':'normalization','parent_policy_digest':content_digest(ep),'parent_https_digest':approval,'expires_at_ms':expiry*1000,'supported_rule_formats':['ares.normalization/1.0.0']};body=canonical_json(dp);da=approve_domain(gate,body,digest_bytes(body),authorize=True)
            catalog={'fields':[{'name':'sensor_name','required':True,'allowed':[{'operation':'nonempty-string','unit':None,'mapping':{}}]}]}
            p={'format':DRAFT_POLICY,'scope':q.scope,'stream':q.stream,'source':q.source,'operator_id':q.operator,'parent_policy_digest':content_digest(ep),'parent_derived_approval_digest':da['approval_digest'],'expires_at_epoch':expiry,'catalog':catalog,'provisional_derived_draft_authorized':True};body=canonical_json(p);self.assertEqual(pending_drafts(f.root,f.store,limit=1),(None,[]));draft_approval=approve_draft(f.root,f.store,body,digest_bytes(body),authorize=True);self.assertEqual(pending_drafts(f.root,f.store,limit=1),(draft_approval['draft_policy_digest'],[receipt['task_id']]));norm_posts=[]
            def normalizer_peer(host,port,**kw):
                c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=response
                def send(method,path,body,headers):
                    self.assertEqual(headers['Authorization'],'Bearer pg-fixture-key');self.assertNotIn(raw.encode(),body);self.assertNotIn(changed,body);self.assertNotIn(b'isolated-private-sample',body);payload=load_json(body);self.assertIn('PROVISIONAL NORMALIZATION DRAFT ONLY',payload['messages'][0]['content']);v=load_json(payload['messages'][1]['content']);h=v['history'];norm_posts.append(v['task_id'])
                    self.assertNotIn('normalization.stage',{t['name'] for t in v['tools']});self.assertNotIn('normalization.test',{t['name'] for t in v['tools']})
                    def tool(n,**args):return {'action':'tool','tool_id':'normalization.'+n,'args':args}
                    if not h:decision=tool('inspect')
                    elif h[-1]['tool_id']=='normalization.inspect':
                        stage=h[-1]['observation']['material']['training'][0];self.assertEqual(stage['captures']['sensor']['value'],'independent-later-value');decision=tool('catalog')
                    elif h[-1]['tool_id']=='normalization.catalog':
                        spec=h[-1]['observation']['material']['contracts']['fields'][0];choice=spec['allowed'][0];decision={'action':'propose','tool_id':'normalization.draft','args':{'slot':0},'rule':{'fields':[{'name':spec['name'],'capture':'sensor','operation':choice['operation'],'unit':choice['unit'],'required':spec['required'],'mapping':[]}]}}
                    elif h[-1]['tool_id']=='normalization.draft':decision=tool('preview',slot=0)
                    else:self.assertEqual(h[-1]['tool_id'],'normalization.preview');self.assertTrue(h[-1]['observation']['data']['training_fit']);decision={'action':'finish','slot':0}
                    response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
                c.request.side_effect=send;return c
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=normalizer_peer),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),mock.patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')):
                service=live_run(f.root,store_factory,budget,parallel=1,poll_seconds=1,stop=Event(),runtime=runtime_binary(),authorize=True,authorize_norm_draft=True,once=True)
            self.assertEqual(service['normalization_drafts_this_run'],1,service);self.assertEqual(service['normalization_draft_uncertain_this_run'],0)
            draft=run_draft(f.root,f.store,receipt['task_id'],budget,draft_policy_digest=draft_approval['draft_policy_digest'],authorize=True)
            self.assertEqual(draft['state'],'drafted',draft);self.assertTrue(draft['proof']['native_parity']);self.assertFalse(draft['semantic_ground_truth_verified']);self.assertFalse(draft['publication_authority']);self.assertEqual(norm_posts,[nt['task_id']]*5);self.assertEqual(draft['trace']['possible_handoffs'],5);self.assertEqual(pending_drafts(f.root,f.store,limit=1),(draft_approval['draft_policy_digest'],[]));self.assertEqual(q.session.get_task(nt['task_id'])['state'],'SUCCEEDED')
            with q.session._native_occurrence_atomic() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],14);self.assertNotIn('independent-later-value',str(db.execute('SELECT * FROM p5_norm_draft_execution').fetchall()))
            self.assertEqual(run_draft(f.root,f.store,receipt['task_id'],budget,draft_policy_digest=draft_approval['draft_policy_digest'],authorize=True),draft)
        stats=independent.status();self.assertEqual(stats['reviewer_tasks_started'],1);self.assertEqual(stats['reviewer_model_verdicts'],{'disagree' if disagree else 'agree':1});self.assertEqual(stats['independently_verified_semantics'],0)
        with PostgreSQLStateStore(DSN,schema=f.schema) as reopened:
            _,_,q2=verify_binding(f.root,reopened)
            self.assertEqual(PostgreSQLLexicalCandidates(q2).get(claim['observation'])['receipt'],receipt)
            self.assertEqual(PostgreSQLProvisionalPublisher(q2).export(f.root,authorize=True),exported)
            self.assertEqual(PostgreSQLIndependentEvidence(q2).get(claim['observation']),seed);self.assertEqual(PostgreSQLIndependentEvidence(q2).status(),stats);self.assertEqual(PostgreSQLIndependentEvidence(q2).request(receipt['task_id'])[0],review_task);self.assertEqual(PostgreSQLIndependentEvidence(q2).request(receipt['task_id'])[1]['state'],'SUCCEEDED')

    def test_clean_cancel_releases_queue_but_unknown_claim_does_not(self):
        from ares_core.postgres_live_material import prepare_live_lexical
        from ares_core.gateway import ModelGateway
        from ares_core.orchestration import LocalWorkflow
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission');self.addCleanup(f.doCleanups);f.setUp()
        configure(f.root,f.store,**f.kw)
        raw=canonical_json({'kind':'pg-live-lexical-wire','sensor':'isolated-private-sample','reading':17})
        f.send(raw,raw)
        self.assertEqual(scan_once(f.root,f.store)['processed'],2)
        _,_,q=verify_binding(f.root,f.store)
        first=q.claim(fixture.uid(),lease_seconds=45,authorize=True)
        with prepare_live_lexical(f.root,f.store,first,scheduler_capacity=1,authorize_local_material=True) as prepared:
            a=prepared.admit(fixture.uid(),ttl_seconds=20,authorize=True)
            owner=prepared.control.session
            workflow=LocalWorkflow(owner,prepared.control.scheduler,ModelGateway(owner,prepared.control.scheduler))
            task=owner.get_task(prepared.task['task_id'])
            workflow.cancel(task['task_id'],expected_revision=task['revision'],operation_id=fixture.uid())
            op=fixture.uid()
            repo=PostgreSQLLexicalCandidates(prepared.control.queue)
            terminal=repo.finish_non_success(prepared,op,workflow=workflow,authorize=True)
            self.assertTrue(terminal['known_no_candidate'])
            self.assertEqual(terminal['job']['state'],'blocked')
            self.assertEqual(repo.finish_non_success(prepared,op,workflow=workflow,authorize=True),terminal)
        second=q.claim(fixture.uid(),lease_seconds=45,authorize=True)
        with prepare_live_lexical(f.root,f.store,second,scheduler_capacity=1,authorize_local_material=True) as prepared:
            prepared.admit(fixture.uid(),ttl_seconds=20,authorize=True)
            owner=prepared.control.session
            workflow=LocalWorkflow(owner,prepared.control.scheduler,ModelGateway(owner,prepared.control.scheduler))
            terminal=PostgreSQLLexicalCandidates(prepared.control.queue).finish_non_success(prepared,fixture.uid(),workflow=workflow,authorize=True)
            self.assertFalse(terminal['known_no_candidate'])
            self.assertEqual(terminal['job']['state'],'needs_reconcile')
        self.assertEqual(q.status()['counts'],{'blocked':1,'needs_reconcile':1})
