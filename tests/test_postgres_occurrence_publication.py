"""Actual PG + Rust + fake HTTPS lexical candidate, PG publication and F07 cache."""
import os,io,ssl,json,time,unittest
from unittest import mock
from private_pg_dns import private_pg_dns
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
    def test_actual_unapproved_taxonomy_proposal_without_complete_upstream(self):
        self._actual_review(disagree=False,incomplete=True)
    def test_actual_neutral_catalog_observed_action_enum_native_taxonomy(self):
        self._actual_review(disagree=False,neutral=True)
    def test_actual_provisional_chain_100_events_10eps(self):
        self._actual_review(disagree=False,neutral=True,load=True)

    def _actual_review(self,disagree,incomplete=False,neutral=False,load=False):
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission');self.addCleanup(f.doCleanups)
        if load:
            from dataclasses import replace
            from ares_core.runtime_flow import BufferLimit
            original=fixture.live_fixture.provision
            original_horizon=fixture.live_fixture.configure_horizon
            cap=BufferLimit(128,128*4096)
            def capacity(root,policy):return original(root,replace(policy,installation=cap,tenant=cap,source=cap,max_observations=128))
            def horizon(flow,p):return original_horizon(flow,replace(p,retirement=replace(p.retirement,max_tombstones=128)))
            with mock.patch.object(fixture.live_fixture,'provision',side_effect=capacity),mock.patch.object(fixture.live_fixture,'configure_horizon',side_effect=horizon):f.setUp()
        else:f.setUp()
        configure(f.root,f.store,**f.kw)
        self.raw=canonical_json({'kind':'pg-live-wire','sensor':'isolated-private-sample','reading':17,'time':'2031-04-15T11:22:33Z','verb':'READ' if neutral else 'read','actor':'fixture-original-actor','target':'fixture-original-target'}).decode();raw=self.raw;model='qwen4-unlim-xl';src=f.f.policy['source'];posts=[]
        f.send(raw.encode());self.assertEqual(scan_once(f.root,f.store)['processed'],1)
        with self.assertRaises((StateError,ValueError)):current_route(f.root,f.store)
        expiry=f.f.policy['expires_at_epoch'];p=provision(f.root,f.store,b'pg-fixture-key',timeout=5,expires_at_epoch=expiry,max_provider_handoffs=24,authorize=True)
        self.assertEqual(p,provision(f.root,f.store,b'pg-fixture-key',timeout=5,expires_at_epoch=expiry,max_provider_handoffs=24,authorize=True))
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
                    observed=json.loads(next(a['observation']['material']['sample'] for a in h if a['tool_id']=='parser.probe'));native={'format':'ares.parser/1.0.0','id':'ignored','source':src,'version':'1.0.0','capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':observed['kind']},'captures':[{'name':k,'key':k,'required':True} for k in ('sensor','reading','time','verb','actor','target')]};decision={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(native,{'view':{'domain':'parser'}})}
                elif h[-1]['tool_id']=='parser.draft':decision={'action':'tool','tool_id':'parser.run','args':{'target':'draft','slot':0,'sample':0}}
                else:self.assertEqual(h[-1]['tool_id'],'parser.run');self.assertEqual(h[-1]['observation']['data']['outcome'],'unique_match');decision={'action':'finish','slot':0}
                response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
            c.request.side_effect=send;return c
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=factory),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),private_pg_dns(DSN):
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
        changed=canonical_json({'kind':'pg-live-wire','sensor':'independent-later-value','reading':99,'time':'2031-04-16T11:22:33Z','verb':'READ' if neutral else 'read','actor':'fixture-later-actor','target':'fixture-later-target'})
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
                    sample=h[-1]['observation']['material']['sample'];self.assertEqual(sample.encode(),changed);observed=json.loads(sample);native={'format':'ares.parser/1.0.0','id':'ignored','source':src,'version':'1.0.0','capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':observed['kind']},'captures':[{'name':('device' if disagree and k=='sensor' else k),'key':k,'required':True} for k in ('sensor','reading','time','verb','actor','target')]};decision={'action':'propose','tool_id':'parser.draft','args':{'slot':0},'rule':_script_rule(native,{'view':{'domain':'parser'}})}
                elif h[-1]['tool_id']=='parser.draft':decision={'action':'tool','tool_id':'parser.run','args':{'target':'draft','slot':0,'sample':0}}
                else:self.assertEqual(h[-1]['tool_id'],'parser.run');decision={'action':'finish','slot':0}
                response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
            c.request.side_effect=send;return c
        from ares_core.stand_pg_live_compose import run as live_run
        from threading import Event
        def store_factory():return PostgreSQLStateStore(DSN,schema=f.schema)
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=reviewer_peer),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),private_pg_dns(DSN):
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
            if not incomplete:
                for name,operation,mapping in [('event_time','utc-timestamp',{}),('action','enum',{'read':'read'}),('subject','nonempty-string',{}),('object','nonempty-string',{})]:catalog['fields'].append({'name':name,'required':True,'allowed':[{'operation':operation,'unit':None,'mapping':mapping}]})
            if neutral:
                from ares_core.provisional_catalog import neutral_normalization_catalog
                catalog=neutral_normalization_catalog(allow_observed_action_enum_proposal=True)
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
                        contracts=h[-1]['observation']['material']['contracts'];specs=contracts['fields'];mapping={'sensor_name':'sensor','event_time':'time','action':'verb','subject':'actor','object':'target'};fields=[]
                        for spec in specs:
                            if spec['name'] not in mapping:continue # no supported observation for optional fields
                            choice=spec['allowed'][0]
                            if neutral and spec['name']=='action':
                                self.assertTrue(contracts['allow_observed_action_enum_proposal']);observed=next(x for x in h if x['tool_id']=='normalization.inspect')['observation']['material']['training'][0]['captures']['verb']['value'];self.assertEqual(observed,'READ');choice={'operation':'enum','unit':None,'mapping':{observed:'read'}}
                            fields.append({'name':spec['name'],'capture':mapping[spec['name']],'operation':choice['operation'],'unit':choice['unit'],'required':spec['required'],'mapping':[{'key':k,'value':v} for k,v in choice['mapping'].items()]})
                        decision={'action':'propose','tool_id':'normalization.draft','args':{'slot':0},'rule':{'fields':fields}}
                    elif h[-1]['tool_id']=='normalization.draft':decision=tool('preview',slot=0)
                    else:self.assertEqual(h[-1]['tool_id'],'normalization.preview');self.assertTrue(h[-1]['observation']['data']['training_fit']);decision={'action':'finish','slot':0}
                    response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
                c.request.side_effect=send;return c
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=normalizer_peer),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),private_pg_dns(DSN):
                service=live_run(f.root,store_factory,budget,parallel=1,poll_seconds=1,stop=Event(),runtime=runtime_binary(),authorize=True,authorize_norm_draft=True,once=True)
            self.assertEqual(service['normalization_drafts_this_run'],1,service);self.assertEqual(service['normalization_draft_uncertain_this_run'],0)
            draft=run_draft(f.root,f.store,receipt['task_id'],budget,draft_policy_digest=draft_approval['draft_policy_digest'],authorize=True)
            self.assertEqual(draft['state'],'drafted',draft);self.assertTrue(draft['proof']['native_parity']);self.assertFalse(draft['semantic_ground_truth_verified']);self.assertFalse(draft['publication_authority']);self.assertEqual(norm_posts,[nt['task_id']]*5);self.assertEqual(draft['trace']['possible_handoffs'],5);self.assertEqual(pending_drafts(f.root,f.store,limit=1),(draft_approval['draft_policy_digest'],[]));self.assertEqual(q.session.get_task(nt['task_id'])['state'],'SUCCEEDED')
            with q.session._native_occurrence_atomic() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],14);self.assertNotIn('independent-later-value',str(db.execute('SELECT * FROM p5_norm_draft_execution').fetchall()))
            self.assertEqual(run_draft(f.root,f.store,receipt['task_id'],budget,draft_policy_digest=draft_approval['draft_policy_digest'],authorize=True),draft)
            if neutral:
                from copy import deepcopy
                from ares_core.postgres_provisional_normalization import _candidate,_execution
                from ares_core.stand_live_lexical import _rows
                from ares_core.f07_pilot import RustRuntime
                from ares_core.provisional_catalog import neutral_normalization_catalog
                with q.session._native_occurrence_atomic() as db:_,rule=_execution(db,q,receipt['task_id'])
                self.assertEqual(next(x for x in rule['fields'] if x['name']=='action')['mapping'],{'READ':'read'});parser=PostgreSQLLexicalCandidates(q).get(claim['observation'])['rule'];stage=_rows(RustRuntime(runtime_binary(),isolated_environment=True),[parser],q.scope,q.source,[changed.decode()])[0]
                self.assertEqual(_candidate(rule,parser,catalog,stage),rule)
                with self.assertRaises((ValueError,StateError)):_candidate(rule,parser,neutral_normalization_catalog(),stage)
                with self.assertRaises((ValueError,StateError)):_candidate(rule,parser,catalog,None)
                for invalid in ({'UNOBSERVED':'read'},{'READ':'read','UNOBSERVED':'list'}):
                    bad=deepcopy(rule);next(x for x in bad['fields'] if x['name']=='action')['mapping']=invalid
                    with self.assertRaises((ValueError,StateError)):_candidate(bad,parser,catalog,stage)
                bad=deepcopy(rule);next(x for x in bad['fields'] if x['name']=='subject').update(operation='enum',mapping={'fixture-later-actor':'read'})
                with self.assertRaises((ValueError,StateError)):_candidate(bad,parser,catalog,stage)
            # P7 is explicit owner preview, derived from actual PG draft receipts.
            from ares_core.postgres_provisional_chain_cache import export_chain
            from ares_core.runtime_pg_chain_cache import projection as chain_projection,CACHE as CHAIN_CACHE
            from ares_core.postgres_control_binding import local_read
            norm_cache=export_chain(f.root,f.store,authorize=True)
            self.assertEqual(norm_cache['generation'],1)
            self.assertEqual(norm_cache['chain_count'],1)
            norm_only_bytes=(f.root/CHAIN_CACHE).read_bytes()
            with mock.patch('ares_core.postgres_provisional_chain_cache.compile_normalization_preview',side_effect=AssertionError('unchanged cache recompiled')):
                self.assertEqual(export_chain(f.root,f.store,authorize=True),norm_cache)
            later=json.loads(changed);later['sensor']='p7-later-private-sensor';later['target']='p7-later-private-target'
            f.send(canonical_json(later))
            self.assertEqual(scan_once(f.root,f.store)['processed'],1)
            with local_read(f.root,'runtime.db') as native_db:
                pv=chain_projection(native_db,canonical_json(q.scope),q.source)
                self.assertEqual(pv['hot_attempts_by_state'],{'provisional_normalized':1})
                self.assertFalse(pv['normalization_authority'])
            self.assertEqual(q.status()['counts'],{'staged':1})
            from ares_core.postgres_provisional_taxonomy import _request as tax_request,approve_route as approve_tax_draft,run_draft as run_tax_draft,pending_drafts as pending_tax,POLICY as TAX_DRAFT_POLICY
            with q.session._native_occurrence_atomic() as db:tax=tax_request(db,q,receipt['task_id'])
            tx,tt=tax;self.assertEqual(tt['state'],'REQUESTED');self.assertEqual(tt['kind'],'taxonomy.provisional-draft');self.assertFalse(tx['semantic_ground_truth_verified'])
            _,_,gate,ep,ha,approval=current_route(f.root,f.store);dp={'format':DERIVED,**gate.identity,'domain':'taxonomy','parent_policy_digest':content_digest(ep),'parent_https_digest':approval,'expires_at_ms':expiry*1000,'supported_rule_formats':['ares.taxonomy/1.0.0']};body=canonical_json(dp);ta=approve_domain(gate,body,digest_bytes(body),authorize=True)
            # This is an independently authored synthetic class/module reference
            # when complete, or explicit unapproved proposal authority otherwise.
            spec={'class_id':'draft.document.activity' if (incomplete or neutral) else 'document.read','class_version':'1.0.0','condition':{'field':'action','equals':'read'},'core':{'event_time':'event_time','action':'action','subject':'subject','object':'object'},'module':{'id':'document','version':'1.0.0','fields':[{'name':'object_id' if neutral else 'sensor','field':'object' if neutral else 'sensor_name','type':'string','unit':None,'required':True}]}}
            cat={'classes':[] if (incomplete or neutral) else [spec],'allow_unapproved_proposals':incomplete or neutral};p={'format':TAX_DRAFT_POLICY,'scope':q.scope,'stream':q.stream,'source':q.source,'operator_id':q.operator,'parent_policy_digest':content_digest(ep),'parent_derived_approval_digest':ta['approval_digest'],'expires_at_epoch':expiry,'catalog':cat,'provisional_derived_draft_authorized':True};body=canonical_json(p);tax_approval=approve_tax_draft(f.root,f.store,body,digest_bytes(body),authorize=True);self.assertEqual(pending_tax(f.root,f.store,limit=1),(tax_approval['draft_policy_digest'],[receipt['task_id']]));tax_posts=[]
            def taxonomy_peer(host,port,**kw):
                c=mock.Mock();c.sock=mock.Mock();c.sock.fileno.return_value=1;response=mock.Mock();response.status=200;response.length=0;response.getheader.side_effect=lambda n,default=None:{'content-type':'text/event-stream; charset=utf-8'}.get(n.lower(),default);c.getresponse.return_value=response
                def send(method,path,body,headers):
                    self.assertEqual(headers['Authorization'],'Bearer pg-fixture-key');self.assertNotIn(raw.encode(),body);self.assertNotIn(changed,body);self.assertNotIn(b'isolated-private-sample',body);payload=load_json(body);self.assertIn('PROVISIONAL TAXONOMY DRAFT ONLY',payload['messages'][0]['content']);v=load_json(payload['messages'][1]['content']);h=v['history'];tax_posts.append(v['task_id']);self.assertNotIn('taxonomy.stage',{t['name'] for t in v['tools']});self.assertNotIn('taxonomy.test',{t['name'] for t in v['tools']})
                    def tool(n,**args):return {'action':'tool','tool_id':'taxonomy.'+n,'args':args}
                    if not h:decision=tool('inspect')
                    elif h[-1]['tool_id']=='taxonomy.inspect':
                        stage=h[-1]['observation']['material']['training'][0];self.assertEqual(stage['values']['object' if neutral else 'sensor_name']['value'],'fixture-later-target' if neutral else 'independent-later-value');decision=tool('catalog')
                    elif h[-1]['tool_id']=='taxonomy.catalog':
                        owner=h[-1]['observation']['material']['contracts'];rule=spec if owner['allow_unapproved_proposals'] else owner['classes'][0];decision={'action':'propose','tool_id':'taxonomy.draft','args':{'slot':0},'rule':rule}
                    elif h[-1]['tool_id']=='taxonomy.draft':decision=tool('preview',slot=0)
                    else:self.assertEqual(h[-1]['tool_id'],'taxonomy.preview');self.assertEqual(h[-1]['observation']['data']['training_fit'],not incomplete);self.assertEqual(h[-1]['observation']['material']['native_preview_executed'],not incomplete);decision={'action':'finish','slot':0}
                    response.read1.side_effect=io.BytesIO(sse([chunk(model,delta={'role':'assistant','content':canonical_json({'decision':decision}).decode()}),chunk(model,finish='stop'),chunk(model,usage={'prompt_tokens':200,'completion_tokens':20,'total_tokens':220},empty=True)])).read
                c.request.side_effect=send;return c
            with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=taxonomy_peer),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),private_pg_dns(DSN):
                service=live_run(f.root,store_factory,budget,parallel=1,poll_seconds=1,stop=Event(),runtime=runtime_binary(),authorize=True,authorize_tax_draft=True,authorize_chain_preview=True,once=True)
            self.assertEqual(service['taxonomy_drafts_this_run'],0 if incomplete else 1);self.assertEqual(service['taxonomy_proposed_unverified_this_run'],1 if incomplete else 0);self.assertEqual(service['taxonomy_draft_uncertain_this_run'],0);self.assertEqual(service['chain_export_failures_this_run'],0)
            td=run_tax_draft(f.root,f.store,receipt['task_id'],budget,draft_policy_digest=tax_approval['draft_policy_digest'],authorize=True)
            self.assertEqual(td['state'],'proposed_unverified' if incomplete else 'drafted',td);self.assertEqual(td['proof']['native_parity'],not incomplete);self.assertFalse(td['proof']['class_module_semantics_approved']);self.assertEqual(td['proof']['matches_owner_catalog'],not (incomplete or neutral));self.assertFalse(td['semantic_ground_truth_verified']);self.assertFalse(td['publication_authority']);self.assertEqual(tax_posts,[tt['task_id']]*5);self.assertEqual(td['trace']['possible_handoffs'],5);self.assertEqual(pending_tax(f.root,f.store,limit=1),(tax_approval['draft_policy_digest'],[]));self.assertEqual(q.session.get_task(tt['task_id'])['state'],'SUCCEEDED');self.assertEqual(run_tax_draft(f.root,f.store,receipt['task_id'],budget,draft_policy_digest=tax_approval['draft_policy_digest'],authorize=True),td)
            with q.session._native_occurrence_atomic() as db:self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],19);self.assertNotIn('independent-later-value',str(db.execute('SELECT * FROM p6_tax_draft_execution').fetchall()))
            cache=export_chain(f.root,f.store,authorize=True)
            self.assertEqual(cache['generation'],1 if incomplete else 2)
            self.assertEqual(cache['chain_count'],1)
            # Same generation after a new PG session, no compiler or model.
            with PostgreSQLStateStore(DSN,schema=f.schema) as reopened:
                with mock.patch('ares_core.postgres_provisional_chain_cache.compile_normalization_preview',side_effect=AssertionError('unchanged cache recompiled')),mock.patch('ares_core.postgres_provisional_chain_cache.compile_taxonomy_preview',side_effect=AssertionError('unchanged taxonomy recompiled')):
                    self.assertEqual(export_chain(f.root,reopened,authorize=True),cache)
            wire=load_json((f.root/CHAIN_CACHE).read_bytes())
            self.assertEqual(wire['body']['entries'][0]['taxonomy'] is None,incomplete)
            self.assertNotIn('p7-later-private-target',str(wire))
            # Owner export includes actual draft proof provenance and immutable
            # P7 generations, not observed values, raw inputs or model contexts.
            from pathlib import Path
            from tempfile import TemporaryDirectory
            from psycopg.conninfo import make_conninfo
            from ares_core.stand_pg_export import export as owner_export
            from ares_core.contracts import digest_bytes
            with TemporaryDirectory() as output,PostgreSQLStateStore(make_conninfo(DSN,options='-c default_transaction_read_only=on'),schema=f.schema) as readonly:
                with mock.patch('sqlite3.connect',side_effect=AssertionError('no local db read in owner export')):
                    ex=owner_export(f.root,readonly,Path(output),max_candidates=10,max_k01_releases=10,max_total_bytes=8*1024*1024,authorize=True)
                manifest=load_json((Path(output)/ex['manifest_file']).read_bytes());self.assertEqual(manifest['pg']['derived']['chain_generation_count'],cache['generation']);objects={}
                for o in manifest['objects']:
                    data=(Path(output)/o['file']).read_bytes();self.assertEqual(digest_bytes(data),o['sha256'])
                    for forbidden in (raw.encode(),changed,b'isolated-private-sample',b'independent-later-value',b'fixture-later-actor',b'fixture-later-target',b'pg-fixture-key'):self.assertNotIn(forbidden,data)
                    objects.setdefault(o['kind'],[]).append(load_json(data))
                nd=objects['normalization-draft'][0];self.assertEqual(nd['execution_receipt_digest'],content_digest(draft));self.assertEqual(nd['stage'],'provisional_normalization_draft');self.assertFalse(nd['semantic_ground_truth_verified'])
                tx=objects['taxonomy-draft'][0];self.assertEqual(tx['execution_receipt_digest'],content_digest(td));self.assertEqual(tx['stage'],'taxonomy_proposed_unverified' if incomplete else 'provisional_taxonomy_draft');self.assertFalse(tx['semantic_ground_truth_verified'])
                self.assertEqual(len(objects['provisional-chain-generation-ref']),cache['generation']);self.assertEqual(objects['provisional-chain-cache-artifact'],[wire]);self.assertFalse(manifest['exchange_authority']);self.assertFalse(manifest['raw_samples_included'])
            # Each send re-attaches actual native F07, including after PG session reopen.
            later['sensor']='p7-final-private-sensor';later['target']='p7-final-private-target'
            f.send(canonical_json(later));f.send(canonical_json(later))
            self.assertEqual(scan_once(f.root,f.store)['processed'],2)
            with local_read(f.root,'runtime.db') as native_db:
                pv=chain_projection(native_db,canonical_json(q.scope),q.source)
                self.assertEqual(pv['hot_attempts_by_state'],{'provisional_normalized':3} if incomplete else {'provisional_normalized':1,'provisional_classified':2})
                self.assertFalse(pv['taxonomy_authority']);self.assertFalse(pv['semantic_ground_truth_verified'])
                rows=native_db.execute('SELECT p.body,o.outcome FROM pg_chain_preview_attempt p JOIN obs o ON o.id=p.observation').fetchall()
                self.assertEqual(len(rows),3)
                self.assertEqual(native_db.execute('SELECT count(*) FROM pg_chain_cache_artifact').fetchone()[0],1)
                for row in rows:
                    self.assertEqual(row['outcome'],'unknown_format') # official bundle never promoted
                    self.assertNotIn('p7-',str(row['body']))
                    attempt=load_json(row['body']);self.assertIsNotNone(attempt['normalization_stage_digest'])
                    if attempt['state']=='provisional_classified':self.assertIsNotNone(attempt['taxonomy_stage_digest'])
            if neutral:
                # A new observed lexical value outside the singleton enum
                # is never guessed or classified, despite parser recognition.
                later['verb']='UNOBSERVED';f.send(canonical_json(later))
                self.assertEqual(scan_once(f.root,f.store)['processed'],1)
                with local_read(f.root,'runtime.db') as native_db:
                    pv=chain_projection(native_db,canonical_json(q.scope),q.source)
                    self.assertEqual(pv['hot_attempts_by_state']['provisional_taxonomy_error'],1)
                # Replayed older cache is disabled for new inputs; official
                # baseline/lexical intake keeps working. PG exact re-export
                # restores the current immutable artifact without compiling.
                (f.root/CHAIN_CACHE).write_bytes(norm_only_bytes)
                later['verb']='READ';f.send(canonical_json(later))
                self.assertEqual(scan_once(f.root,f.store)['processed'],1)
                with local_read(f.root,'runtime.db') as native_db:
                    self.assertIsNone(chain_projection(native_db,canonical_json(q.scope),q.source))
                    self.assertEqual(native_db.execute('SELECT count(*) FROM pg_chain_preview_attempt').fetchone()[0],4)
                with mock.patch('ares_core.postgres_provisional_chain_cache.compile_normalization_preview',side_effect=AssertionError('recovery recompiled')):
                    self.assertEqual(export_chain(f.root,f.store,authorize=True),cache)
                f.send(canonical_json(later));self.assertEqual(scan_once(f.root,f.store)['processed'],1)
                with local_read(f.root,'runtime.db') as native_db:
                    self.assertEqual(chain_projection(native_db,canonical_json(q.scope),q.source)['hot_attempts_by_state']['provisional_classified'],3)
            if load:
                with local_read(f.root,'runtime.db') as native_db:
                    before=chain_projection(native_db,canonical_json(q.scope),q.source)
                    initial_count=native_db.execute('SELECT count(*) FROM obs').fetchone()[0]
                cache_bytes=(f.root/CHAIN_CACHE).read_bytes()
                latencies=[];observation_ids=[];started=time.monotonic()
                # Two actual F07 attachments, no PG even at restart. Existing
                # native subprocess adapter, no model/network, no compiler.
                with mock.patch('ares_core.postgres._connect',side_effect=AssertionError('PG opened in hot path')),mock.patch('ares_core.postgres._PostgreSQLSession._native_occurrence_atomic',side_effect=AssertionError('PG transaction in hot path')),mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=AssertionError('provider hot path')),mock.patch('ares_core.postgres_provisional_chain_cache.compile_normalization_preview',side_effect=AssertionError('hot compile')):
                    for offset in (0,50):
                        with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
                            binding=origin.bind(ingress.flow,ingress.scope,ingress.source,ingress.operator_id,f.f.pd,'a'*64)
                            for i in range(offset,offset+50):
                                time.sleep(max(0,started+i/10-time.monotonic()))
                                raw_load=canonical_json({**later,'reading':i,'target':'p7-load-private-'+str(i)})
                                delivery=event(now(),raw_load);t=time.monotonic()
                                got=ingress.ingest_bytes(delivery['id'],0,raw_load,delivery_time_ms=delivery['received_at_ms'],live_context=binding)
                                latencies.append(time.monotonic()-t)
                                self.assertTrue(got['ack']);self.assertFalse(got['duplicate']);self.assertEqual(got['outcome'],'unknown_format')
                                self.assertEqual(got['parser_stage']['state'],'unique_match');observation_ids.append(got['observation_id'])
                elapsed=time.monotonic()-started
                self.assertEqual(len(set(observation_ids)),100);self.assertEqual((f.root/CHAIN_CACHE).read_bytes(),cache_bytes)
                total=0
                while True:
                    scan=scan_once(f.root,f.store)
                    total+=scan['processed']
                    if not scan['processed']:break
                self.assertEqual(total,100)
                with local_read(f.root,'runtime.db') as native_db:
                    after=chain_projection(native_db,canonical_json(q.scope),q.source)
                    self.assertEqual(after['hot_attempts_by_state']['provisional_classified']-before['hot_attempts_by_state']['provisional_classified'],100)
                    self.assertEqual(after['generation'],cache['generation']);self.assertEqual(after['cache_digest'],cache['cache_digest'])
                    self.assertFalse(after['normalization_authority']);self.assertFalse(after['taxonomy_authority'])
                    counts=native_db.execute('SELECT count(*) AS n,count(raw) AS retained,coalesce(sum(CASE WHEN raw IS NOT NULL THEN size ELSE 0 END),0) AS bytes,max(expires) AS expiry FROM obs').fetchone()
                    self.assertEqual(counts['n'],initial_count+100);self.assertLessEqual(counts['n'],128);self.assertLessEqual(counts['retained'],128);self.assertLessEqual(counts['bytes'],128*4096)
                    self.assertEqual(native_db.execute('SELECT count(*) FROM pg_chain_cache_artifact').fetchone()[0],1)
                    self.assertEqual(native_db.execute("SELECT count(*) FROM obs WHERE outcome='complete'").fetchone()[0],0)
                    self.assertNotIn('p7-load-private-',str(native_db.execute('SELECT body FROM pg_chain_preview_attempt').fetchall()))
                # Deterministic expiry boundary through actual F07 method;
                # no clock alteration of delivery or provider authority.
                with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
                    original_clock=ingress.flow.clock
                    try:ingress.flow.clock=lambda:counts['expiry']+1;ingress.flow.expire()
                    finally:ingress.flow.clock=original_clock
                with local_read(f.root,'runtime.db') as native_db:
                    self.assertEqual(native_db.execute('SELECT count(raw) FROM obs').fetchone()[0],0)
                    self.assertEqual(native_db.execute('SELECT count(*) FROM obs').fetchone()[0],counts['n'])
                    self.assertEqual(chain_projection(native_db,canonical_json(q.scope),q.source),after)
                print(canonical_json({'p7_actual_f07_load':True,'target_eps':10,'events':100,'elapsed_seconds_ms':round(elapsed*1000),
                    'observed_eps_milli':round(100/elapsed*1000),'latency_p50_us':round(sorted(latencies)[49]*1000000),'latency_p95_us':round(sorted(latencies)[94]*1000000),
                    'latency_max_us':round(max(latencies)*1000000),'raw_count_before_expiry':counts['retained'],'raw_bytes_before_expiry':counts['bytes'],
                    'raw_count_after_expiry':0,'metadata_count_after_expiry':counts['n'],'metadata_cap':128,'official_complete':0,'new_provider_handoffs':0}).decode(),flush=True)
                # Now explicitly retire only expired metadata after PG grants.
                # All 100 new P7 events and 10 setup observations have durable
                # scanner dispositions; review/draft tasks are terminal.
                from ares_core.postgres_expired_retirement import approve_retirement,_export
                from ares_core.runtime_retention import status as retirement_status
                approved=approve_retirement(f.root,f.store,authorize=True)
                marker,origin_doc,rq=verify_binding(f.root,f.store)
                fake_now=counts['expiry']+1
                rq.clock=lambda:fake_now
                retired=0
                for _ in range(5):
                    g=_export(f.root,marker,origin_doc,rq)
                    with RuntimeIngressStand.open(f.root,runtime_binary=runtime_binary(),busy_timeout_seconds=1) as ingress:
                        original_clock=ingress.flow.clock
                        try:
                            ingress.flow.clock=lambda:fake_now
                            m=ingress.maintain_horizon(ingress.horizon_policy,limit=ingress.policy.max_batch)
                        finally:ingress.flow.clock=original_clock
                        retired+=m.get('retired_pg_unknown_this_batch',0)
                    if retired==counts['n']:break
                self.assertEqual(retired,counts['n'])
                with local_read(f.root,'runtime.db') as native_db:
                    rr=retirement_status(native_db,canonical_json(q.scope),q.source)
                    self.assertEqual(rr['retired_pg_unknown'],counts['n']);self.assertEqual(rr['retired_complete'],0)
                    self.assertEqual(native_db.execute('SELECT count(*) FROM obs').fetchone()[0],0)
                    self.assertEqual(native_db.execute('SELECT count(*) FROM research_failures').fetchone()[0],0)
                    self.assertEqual(native_db.execute('SELECT count(*) FROM pg_chain_preview_attempt').fetchone()[0],0)
                    self.assertLessEqual(rr['tombstones'],128)
                with q.session._native_occurrence_atomic() as db:
                    self.assertEqual(db.execute('SELECT count(*) FROM p8_retirement_grant').fetchone()[0],counts['n'])
                    self.assertEqual(db.execute('SELECT count(*) FROM p2_ingress_disposition').fetchone()[0],counts['n'])
                    self.assertEqual(db.execute('SELECT count(*) FROM k06_feedback').fetchone()[0],counts['n'])
                print(canonical_json({'p8_actual_pg_bounded_retirement':True,'retired_pg_unknown':retired,
                     'local_obs_after_retirement':0,'local_failure_journal_after_retirement':0,'local_chain_attempts_after_retirement':0,
                     'pg_grants':retired,'pg_dispositions':retired,'pg_feedback':retired,'official_complete':0}).decode(),flush=True)
            self.assertEqual(q.status()['counts'],{'staged':1})
            with q.session._native_occurrence_atomic() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],19)
                self.assertNotIn('p7-final-private-target',str(db.execute('SELECT body FROM p7_chain_cache').fetchall()))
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
