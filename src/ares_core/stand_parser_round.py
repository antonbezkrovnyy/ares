"""Owner-reviewed parser-only learning rounds; native preview, real K01, separate CAS.

Synthetic/projected teaching only, local trusted scripted callback, no model
network. A parser-only success is not a complete normalized event or K06 resolution.
"""
from copy import deepcopy
from uuid import UUID,uuid4
from .contracts import content_digest,canonical_json,load_json,digest_bytes,validate_id
from .compiler import compile_parser_preview
from .domains import RuleSet
from .domains.rules import ref,token
from .f07_pilot import RustRuntime
from .fixture_ingress import read_fixture_manifest
from .gateway import Limits
from .parser_controls import freeze_controls,check_rule,evaluate_parser,record_bytes,MAX_CONTROLS
from .stand_family_parser import FamilyParserBridge,budget_check
from .stand_learning import need,js,now,is_digest,LearningError
from .stand_research import StandResearch,_document

FORMAT='ares.local.stand.parser-round/1.0.0'
POLICY='ares.local.stand.parser-round.policy/1.0.0'
FIELDS=set('format scope source operator_id classification previous_pin representative rule_id training controls blind_controls owner_contract budget shared_quota expires_at_epoch'.split())
LIVE_CLASS='live_projected_synthetic_teaching'
LIVE_TRANSPORT='approved_https_live_projection'
HTTPS_MODES=('approved_https_projection','approved_https_independent',LIVE_TRANSPORT)
STATES=('approved','prepared','staged','publishing','assembled','activating','active','reused','blocked','needs_reconcile','revoked')

def uid():return str(uuid4())
def op(value):return str(UUID(hex=content_digest(value)[:32],version=4))

def _preview(stand,rules,records):
    native=RustRuntime(stand.runtime.binary,isolated_environment=True)
    art=compile_parser_preview(rules['parsers'],parser_components=rules.get('parser_components'))
    need(type(records) is list and 0<len(records)<=256 and all(type(x) is dict and set(x)=={'scope','source','observation_id','raw'} and x['scope']==stand.scope and x['source']==stand.source for x in records),'parser_round_inputs')
    got=native._call('parse-preview',art,records)
    need(type(got) is list and len(got)==len(records),'parser_round_native_result');return got

class _ReviewedBridge(FamilyParserBridge):
    def __init__(self,rounds):super().__init__(rounds.stand);self.rounds=rounds
    def _frozen(self,family,manifest_digest):return self.rounds._binding(family,manifest_digest)
    def _budget_check(self,bind,budget):return budget_check(budget,scripted=self.rounds._get(bind['family'])[0].get('transport') not in HTTPS_MODES)
    def _live(self,p):self.rounds._binding(p['family'],p['manifest_digest'])
    def _bind_task(self,bind,domain,f):
        p,_,_=self.rounds._get(bind['family'])
        if p.get('transport')!=LIVE_TRANSPORT:return super()._bind_task(bind,domain,f)
        from .research_reconcile import TaskPlan
        current=self.rounds._live_projection(p)
        need(current['representative']==bind['representative'] and domain._training==tuple(p['training']) and content_digest(f['feedback_ref'])==bind['representative']['feedback_digest'],'parser_round_live_task_binding')
        return self.stand.reconciler.related_task(f['feedback_ref']['entity']['id'],'parser',TaskPlan.for_domain(domain))
    def _native_proof(self,p,rule,peers,data):
        # Unlike flat-JSON family discovery, independently reviewed rounds may
        # contain both globally unknown negatives and candidate-only negatives.
        proof={};digests=[];s=self.stand
        for lane,rows in (('validation',data['controls']),('blind',data['blind_controls'])):
            python=evaluate_parser(rule,rows,competing_rules=peers)
            native=self.rounds._native_controls(rule,peers,rows)
            proof[lane]={'owner_passed':python['passed'],'native_passed':native,'rows':len(rows),'checks':python['checks']}
            digests.append({'lane':lane,'controls_digest':content_digest(rows),'native_passed':native,'owner_passed':python['passed']})
        baseline=[x for x in s.bundles.evidence(p['pin']['baseline_pin'])['examples'] if x['source']==s.source]
        records=[{k:x[k] for k in ('scope','source','observation_id','raw')} for x in baseline]
        regression=bool(peers and records and _preview(s,{'parsers':peers},records)==_preview(s,{'parsers':[*peers,rule]},records))
        prior=self.rounds._prior_controls(p['pin'],rule,peers)
        proof.update(peer_regression_passed=regression,peer_regression_rows=len(records),prior_parser_controls=prior,
                     passed=bool(regression and prior['passed'] and all(proof[k]['owner_passed'] and proof[k]['native_passed'] for k in ('validation','blind'))),
                     proof_digest=content_digest({'controls':digests,'prior':prior,'regression':regression}))
        return proof

class ParserRound:
    def __init__(self,stand):
        self.stand=stand;self.session=stand.session;self.identity={'scope':stand.scope,'source':stand.source,'operator_id':stand.operator_id};self.key=(js(stand.scope),stand.source,stand.operator_id)
        self.session.authorize('parser.round.journal')
        with self.session.atomic() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS stand_parser_round(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,round_id TEXT NOT NULL,policy TEXT NOT NULL,file_sha TEXT NOT NULL,receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,round_id))''')
            db.execute('''CREATE TABLE IF NOT EXISTS stand_parser_overlays(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,overlay_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,overlay_id))''')
            db.execute('''CREATE TABLE IF NOT EXISTS stand_parser_overlay_active(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,overlay_id TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id))''')
            db.execute('''CREATE TABLE IF NOT EXISTS stand_parser_overlay_operations(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,operation TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,operation))''')
        self.bridge=_ReviewedBridge(self)
    def _pin(self,baseline,rules,previous):
        artifact=compile_parser_preview(rules['parsers'],parser_components=rules.get('parser_components'))
        identity={'format':'ares.local.parser-overlay.pin/1.0.0','baseline_pin':baseline,'scope':self.stand.scope,'source_id':self.stand.source,'previous_overlay_id':previous,'rules_digest':artifact['rules_digest'],'artifact_digest':artifact['artifact_digest']}
        return {**identity,'overlay_id':content_digest(identity)},artifact
    def _baseline(self):
        s=self.stand;pin=s.active_pin();need(pin is not None,'parser_round_base_pin')
        rules=s.bundles.rules(pin);pp,artifact=self._pin(pin,rules,None);prior=s.reconciler.assembly(s.source,pin['bundle_id'])
        if prior is None:need(s._native_pin(pin['bundle_id'])==pin,'parser_round_prior')
        else:need(prior['pin']==pin,'parser_round_prior')
        return {'pin':pp,'rules':rules,'artifact':artifact,'rule_refs':prior['rule_refs'] if prior else [],'closure':prior['closure'] if prior else [],'proof':None}
    def _overlay(self,pin):
        base=self._baseline();need(pin['baseline_pin']==base['pin']['baseline_pin'],'parser_round_baseline_changed')
        if pin==base['pin']:return base
        with self.session.atomic() as db:r=db.execute('SELECT body,digest FROM stand_parser_overlays WHERE scope=? AND source=? AND operator_id=? AND overlay_id=?',(*self.key,pin['overlay_id'])).fetchone()
        need(r is not None,'parser_round_overlay_missing');body=load_json(r['body'])
        actual,artifact=self._pin(pin['baseline_pin'],body['rules'],pin['previous_overlay_id'])
        need(content_digest(body)==r['digest'] and body['pin']==pin==actual and body['artifact']==artifact,'parser_round_overlay_integrity')
        return body
    def _active(self):
        with self.session.atomic() as db:r=db.execute('SELECT overlay_id FROM stand_parser_overlay_active WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()
        if r is None:return self._baseline()
        with self.session.atomic() as db:body=db.execute('SELECT body,digest FROM stand_parser_overlays WHERE scope=? AND source=? AND operator_id=? AND overlay_id=?',(*self.key,r[0])).fetchone()
        need(body is not None,'parser_round_overlay_missing');value=load_json(body['body']);need(content_digest(value)==body['digest'],'parser_round_overlay_integrity')
        return self._overlay(value['pin'])
    def active_parser_pin(self):return self._active()['pin']
    def active_parser_rules(self):return deepcopy(self._active()['rules'])
    def candidate_rules(self,rid):
        p,v,_=self._get(rid);need(v['state'] in ('staged','publishing','assembled'),'parser_round_candidate')
        _,_,_,_,rule,_,rules,_,_=self._preflight(p,v);return rules
    def _row(self,db,rid):
        r=db.execute('SELECT * FROM stand_parser_round WHERE scope=? AND source=? AND operator_id=? AND round_id=?',(*self.key,rid)).fetchone()
        if r is None:return None
        p=load_json(r['policy']);v=load_json(r['receipt'])
        need(content_digest(p)==rid and content_digest(v)==r['receipt_digest'] and v['round_id']==rid and v['state'] in STATES and all(p[k]==x for k,x in self.identity.items()),'parser_round_integrity')
        return p,v,r['file_sha']
    def _get(self,rid):
        need(is_digest(rid),'parser_round_identity')
        with self.session.atomic() as db:r=self._row(db,rid)
        need(r is not None,'parser_round_missing');return r
    def _save(self,p,v,**changes):
        new={**v,**changes}
        with self.session.atomic() as db:
            n=db.execute('UPDATE stand_parser_round SET receipt=?,receipt_digest=? WHERE scope=? AND source=? AND operator_id=? AND round_id=? AND receipt_digest=?',(js(new),content_digest(new),*self.key,v['round_id'],content_digest(v))).rowcount
            need(n==1,'parser_round_conflict')
        return new
    def _live_projection(self,p,*,historical=False):
        from .stand_live_projection import LiveProjection
        from . import runtime_live_origin as origin
        s=self.stand;l=p['live_projection'];r=p['representative'];oid=r['observation_id']
        need(type(l) is dict and set(l)=={'family','manifest_digest'} and all(is_digest(l[k]) for k in l),'parser_round_live_manifest')
        x=LiveProjection(s).binding(l['manifest_digest']);m=x['manifest'];ref_=x['representative'];receipt=x['origin_receipt']
        need(content_digest(m)==l['manifest_digest'] and m['family']==l['family'] and m['classification']=='live_projected_synthetic_teaching_candidates' and m['external_model_authorized'] is False and m['original_values_or_row_mapping_emitted'] is False and all(m[k]==v for k,v in self.identity.items()) and m['runtime_stream_id']==s.flow.research_stream_id,'parser_round_live_manifest')
        need(p['training'] and all(t in m['teaching'] for t in p['training']) and m['teaching_digests']==[digest_bytes(t.encode('utf-8','strict')) for t in m['teaching']] and p['owner_contract']==m['owner_contract'],'parser_round_live_training')
        ob=s.observation(oid);f=s.feedback(oid,1)
        need(ob['availability']=='retained' and ob['outcome']=='unknown_format' and ob['attempt']==r['attempt']==1 and ob['pin']==p['previous_pin']['baseline_pin']==s.active_pin() and (historical or p['previous_pin']==self.active_parser_pin()),'parser_round_live_retained')
        need(f['feedback_ref']==r['feedback_ref'] and f['owner_domain']=='parser' and f['outcome']=='unknown_format','parser_round_live_feedback')
        actual=origin.read(s.flow,s.scope,s.source,oid)
        need(actual is not None and actual==receipt and actual['policy_digest']==m['origin_policy_digest'] and actual['classification']==m['source_classification'] and actual['input_digest']==r['input_sha256'] and actual['runtime_stream_id']==m['runtime_stream_id'] and actual['raw_expiry_epoch']==ob['expires'],'parser_round_live_origin')
        expected={'observation_id':oid,'attempt':1,'feedback_digest':content_digest(f['feedback_ref']),'input_digest':r['input_sha256'],'expires':min(ob['expires'],m['expires_at_epoch'])}
        need({**ref_,'expires':min(ref_['expires'],m['expires_at_epoch'])}==expected and now()<expected['expires'],'parser_round_live_representative')
        raw=s.read_failed_input(oid,1,authorize_material=lambda v:v['feedback_ref']==f['feedback_ref'])
        need(digest_bytes(raw.encode('utf-8','strict'))==r['input_sha256'] and raw not in m['teaching'] and raw not in [v['raw'] for v in p['controls']+p['blind_controls']],'parser_round_live_overlap')
        preview=_preview(s,self._overlay(p['previous_pin'])['rules'],[{'scope':s.scope,'source':s.source,'observation_id':oid,'raw':raw}])[0]
        need(preview['outcome']=='unknown_format','parser_round_already_recognized')
        return {'manifest':m,'representative':expected,'origin_receipt':actual}
    def _representative(self,p,*,historical=False):
        if p.get('transport')==LIVE_TRANSPORT:return self._live_projection(p,historical=historical)['representative']
        s=self.stand;r=p['representative'];oid=r['observation_id'];attempt=r['attempt'];ob=s.observation(oid)
        need(ob['availability']=='retained' and ob['outcome']=='unknown_format' and ob['attempt']==attempt==1 and ob['pin']==p['previous_pin']['baseline_pin']==s.active_pin() and (historical or p['previous_pin']==self.active_parser_pin()),'parser_round_retained_input')
        f=s.feedback(oid,attempt);need(f['feedback_ref']==r['feedback_ref'] and f['owner_domain']=='parser' and f['outcome']=='unknown_format','parser_round_feedback')
        origin=s.flow.ingress_origin(s.scope,oid);need(origin['input_digest']==r['input_sha256'] and origin['source']==s.source and origin['runtime_stream_id']==s.flow.research_stream_id,'parser_round_origin')
        manifest=read_fixture_manifest(s.root/'fixture-uploads.db',scope=s.scope,source=s.source,upload_id=origin['upload_id'],operator_id=s.operator_id,runtime_stream_id=s.flow.research_stream_id)
        need(manifest['classification']=='synthetic_fixture' and 0<=origin['position']<manifest['row_count'],'parser_round_origin')
        raw=s.read_failed_input(oid,attempt,authorize_material=lambda x:x['feedback_ref']==f['feedback_ref'])
        need(raw in p['training'] and digest_bytes(raw.encode('utf-8','strict'))==r['input_sha256'],'parser_round_training')
        preview=_preview(s,self._overlay(p['previous_pin'])['rules'],[{'scope':s.scope,'source':s.source,'observation_id':oid,'raw':raw}])[0]
        need(preview['outcome']=='unknown_format','parser_round_already_recognized')
        return {'observation_id':oid,'attempt':attempt,'feedback_digest':content_digest(f['feedback_ref']),'input_digest':r['input_sha256'],'expires':ob['expires']}
    def _prior(self,pin,svc=None):
        record=self._overlay(pin);prior={'pin':pin,'rule_refs':record['rule_refs'],'closure':record['closure']}
        if svc is not None:
            for r in prior['closure']:need(svc.reader.head(r['kind'],r['id'],domain=r['domain'])==r,'parser_round_prior_stale')
        return prior
    def approve(self,body,sha,*,authorize):
        need(authorize is True,'parser_round_approval');self.session.authorize('parser.round.approve')
        p=_document(body,sha);need(type(p) is dict,'parser_round_policy');live=p.get('transport')==LIVE_TRANSPORT;need(((set(p)==FIELDS|{'transport','live_projection'} and live and p['classification']==LIVE_CLASS) or (not live and (set(p)==FIELDS or (set(p)==FIELDS|{'transport'} and p.get('transport') in HTTPS_MODES)) and p['classification']=='synthetic_fixture')) and p['format']==POLICY and all(p[k]==x for k,x in self.identity.items()),'parser_round_policy')
        rid=content_digest(p)
        with self.session.atomic() as db:old=self._row(db,rid)
        if old:need(old[0]==p and old[2]==sha,'parser_round_conflict');return self.status(rid)
        need(type(p['expires_at_epoch']) is int and now()<p['expires_at_epoch'] and p['previous_pin']==self.active_parser_pin() and token(p['rule_id']),'parser_round_policy')
        r=p['representative'];need(type(r) is dict and set(r)=={'observation_id','attempt','input_sha256','feedback_ref'} and is_digest(r['input_sha256']),'parser_round_representative');validate_id(r['observation_id'])
        training=p['training'];need(type(training) is list and 0<len(training)<=16 and all(type(x) is str for x in training),'parser_round_training')
        for raw in training:record_bytes(raw)
        controls=freeze_controls(p['controls']);blind=freeze_controls(p['blind_controls']);need(len(controls)+len(blind)<=MAX_CONTROLS and all({x['category'] for x in rows}=={'positive','negative','boundary'} for rows in (controls,blind)),'parser_round_controls')
        all_raw=training+[x['raw'] for x in controls+blind];need(len(set(all_raw))==len(all_raw),'parser_round_overlap')
        need(type(p['owner_contract']) is dict and len(canonical_json(p['owner_contract']))<=4096 and all(canonical_json(x['raw']) not in canonical_json(p['owner_contract']) for x in controls+blind),'parser_round_contract')
        https=p.get('transport') in HTTPS_MODES;budget_check(p['budget'],scripted=not https);q=p['shared_quota'];need(type(q) is dict and set(q)==set(Limits.__dataclass_fields__) and type(q['max_concurrent']) is int and (1<=q['max_concurrent']<=12 if https else q['max_concurrent']==1),'parser_round_quota')
        representative=self._representative(p);need(now()<representative['expires'],'parser_round_retained_input')
        rules=self._overlay(p['previous_pin'])['rules'];need(all(x['id']!=p['rule_id'] for x in rules['parsers']),'parser_round_rule_exists');[check_rule(x) for x in rules['parsers']]
        baseline=self.stand.bundles.evidence(p['previous_pin']['baseline_pin'])['examples'];need(not set(all_raw)&{x['raw'] for x in baseline},'parser_round_regression_overlap')
        prior=self._prior(p['previous_pin']);v={'round_id':rid,'state':'approved','previous_pin':p['previous_pin'],'prior_assembly':prior,'task_id':None,'candidate_digest':None,'proof':None,'release_ref':None,'assembly':None,'activation_op':None,'reason':None}
        with self.session.atomic() as db:
            if not https:self.bridge.configure_scripted_quota(Limits(**q),authorize=True)
            db.execute('INSERT INTO stand_parser_round VALUES(?,?,?,?,?,?,?,?)',(*self.key,rid,js(p),sha,js(v),content_digest(v)))
        return self.status(rid)
    def _binding(self,rid,manifest_digest,*,historical=False):
        p,v,_=self._get(rid);need(manifest_digest==rid and v['state'] in ('approved','prepared','staged','publishing','assembled','activating') and now()<p['expires_at_epoch'] and (historical or p['previous_pin']==self.active_parser_pin()),'parser_round_binding')
        r=self._representative(p,historical=historical);peers=[check_rule(x) for x in self._overlay(p['previous_pin'])['rules']['parsers']]
        need(all(x['id']!=p['rule_id'] for x in peers),'parser_round_rule_exists')
        data={'training':p['training'],'controls':p['controls'],'blind_controls':p['blind_controls']}
        bind={'format':FORMAT,**self.identity,'family':rid,'manifest_digest':rid,'policy_digest':rid,'pin':p['previous_pin'],'rule_id':p['rule_id'],'representative':r,'peer_digest':content_digest(peers),'contract_digest':content_digest(p['owner_contract']),'evidence_expires':r['expires'],'policy_expires':p['expires_at_epoch']}
        return bind,data,peers,p['owner_contract']
    def prepare(self,rid,*,authorize):
        need(authorize is True,'parser_round_approval');p,v,_=self._get(rid)
        if v['state']!='approved':return self.status(rid)
        x=self.bridge.prepare(rid,rid,p['budget'],authorize=True);need(x['receipt']['state']=='prepared','parser_round_task')
        self._save(p,v,state='prepared',task_id=x['receipt']['task_id']);return self.status(rid)
    def run(self,rid,decide,*,authorize):
        need(authorize is True and callable(decide),'parser_round_approval');p,v,_=self._get(rid)
        if v['state']!='prepared':return self.status(rid)
        need(p.get('transport') not in HTTPS_MODES,'parser_round_transport_mismatch')
        # Prior owner controls are private regression evidence, never sent to callback.
        x=self.bridge.run(rid,rid,decide,authorize=True);b=x['receipt']
        state='staged' if b['state']=='staged' else 'needs_reconcile' if x['reconciliation_required'] else 'blocked'
        self._save(p,v,state=state,candidate_digest=b['candidate_digest'],proof=b['proof'],reason=None if state=='staged' else 'parser_round_not_proved');return self.status(rid)
    def _native_controls(self,rule,peers,rows):
        s=self.stand;target=ref(rule);inputs=[{'raw':r['raw'],'scope':s.scope,'source':s.source,'observation_id':uid()} for r in rows]
        native=_preview(s,{'parsers':[rule,*peers]},inputs);alone=_preview(s,{'parsers':[rule]},inputs)
        for row,x,one in zip(rows,native,alone):
            exp=row['expected'];out=exp['outcome']
            if out=='unique_match':ok=x['outcome']=='unique_match' and x['parser']==target and x['matched_parsers']==[target] and x.get('capture_schema')==rule['capture_schema'] and x['captures']==exp['captures'] and exp['residual']==''
            elif out=='candidate_rejected':ok=one['outcome']=='unknown_format' and one['captures'] is None and x['outcome'] in ('unique_match','unknown_format') and target not in x['matched_parsers'] and exp['residual']==row['raw']
            else:ok=x['outcome']=='unknown_format' and x['captures'] is None and exp['residual']==row['raw']
            if not ok:return False
        return True
    def _prior_controls(self,pin,rule,peers):
        prior=self._prior(pin)
        if not prior['rule_refs']:return {'passed':True,'rows':0,'releases':0,'digest':content_digest([])}
        records=[];rows=0;passed=True
        with StandResearch(self.stand,existing_knowledge=True) as svc:
            self._prior(pin,svc)
            for r in prior['rule_refs']:
                if r['domain']!='parser':continue
                rec=svc.reader.read(r);old=check_rule(rec['content']);need(old in peers,'parser_round_prior_rule')
                evidence=[svc.reader.read_evidence(e)['content'] for e in rec['evidence'] if e['kind']=='controls']
                cases=[x['cases'] for x in evidence if type(x) is dict and x.get('target')==old['id'] and 'cases' in x]
                need(len(cases)==1,'parser_round_prior_controls');cases=freeze_controls(cases[0]);rows+=len(cases)
                other=[x for x in [*peers,rule] if ref(x)!=ref(old)]
                ok=evaluate_parser(old,cases,competing_rules=other)['passed'] and self._native_controls(old,other,cases)
                records.append({'ref':r,'controls_digest':content_digest(cases),'passed':ok});passed&=ok
        return {'passed':passed,'rows':rows,'releases':len(records),'digest':content_digest(records)}
    def _frozen_candidate(self,p,v):
        rid=v['round_id'];bind,data,peers,contract=self._binding(rid,rid,historical=True)
        with self.session.atomic() as db:b=self.bridge._row(db,rid)
        need(b and b[0]=={**bind,'budget':p['budget']} and b[1]['state']=='staged' and b[1]['task_id']==v['task_id'] and b[1]['candidate_digest']==v['candidate_digest'],'parser_round_candidate')
        with self.bridge._domain(bind,data,peers,contract) as d:rule=d.rule_for_candidate(b[1]['task_id'],b[1]['candidate_ref'])
        need(content_digest(rule)==v['candidate_digest'],'parser_round_candidate')
        return bind,data,peers,contract,rule,b
    def _latest_plan(self,p,v,bind,data,rule):
        """Local evidence revalidation, never invoke the proposer again."""
        s=self.stand;latest=self.active_parser_pin();record=self._overlay(latest)
        need(latest['baseline_pin']==p['previous_pin']['baseline_pin']==s.active_pin(),'parser_round_baseline_changed')
        peers=[check_rule(x) for x in record['rules']['parsers']]
        prior=self._prior(latest)
        if prior['closure']:
            with StandResearch(s,existing_knowledge=True) as svc:self._prior(latest,svc)
        r=bind['representative'];raw=s.read_failed_input(r['observation_id'],r['attempt'],authorize_material=lambda x:content_digest(x['feedback_ref'])==r['feedback_digest'])
        need(digest_bytes(raw.encode('utf-8','strict'))==r['input_digest'] and now()<r['expires'],'parser_round_retained_input')
        if latest!=p['previous_pin']:
            raws=list(dict.fromkeys([raw,*data['training']]))
            inputs=[{'scope':s.scope,'source':s.source,'observation_id':uid(),'raw':x} for x in raws]
            current=_preview(s,record['rules'],inputs);own=_preview(s,{'parsers':[rule]},inputs)
            conflict={'mode':'conflict','pin':latest,'reason':'parser_round_competing_semantics'}
            if not all(x['outcome']=='unique_match' and x['parser']==ref(rule) for x in own):return conflict
            if any(x['outcome']!='unknown_format' for x in current):
                if not all(x['outcome']=='unique_match' and len(x['matched_parsers'])==1 and x['parser']==current[0]['parser'] for x in current):return conflict
                matching=[x for x in peers if ref(x)==current[0]['parser']]
                if len(matching)!=1:return conflict
                existing=matching[0];others=[x for x in peers if ref(x)!=ref(existing)]
                same=existing['capture_schema']==rule['capture_schema'] and all(a['captures']==b['captures'] and a.get('capture_schema')==b.get('capture_schema') for a,b in zip(current,own))
                checked=all(evaluate_parser(existing,data[lane],competing_rules=others)['passed'] and self._native_controls(existing,others,data[lane]) for lane in ('controls','blind_controls'))
                refs=[rr for rr in prior['rule_refs'] if rr['domain']=='parser' and rr['id']==existing['id'] and rr['version']==existing['version']]
                if not (same and checked and len(refs)==1):return conflict
                with StandResearch(s,existing_knowledge=True) as svc:need(svc.reader.read(refs[0])['content']==existing,'parser_round_reuse_release')
                receipt={'mode':'reuse','pin':latest,'release_ref':refs[0],'candidate_digest':content_digest(rule),'control_digests':[content_digest(data[k]) for k in ('controls','blind_controls')],'representative_digest':r['input_digest'],'training_digest':content_digest(data['training'])}
                return {**receipt,'proof_digest':content_digest(receipt)}
            if any(x['id']==rule['id'] for x in peers):return conflict
        proof=self.bridge._native_proof({**bind,'pin':latest},rule,peers,data)
        if not proof['passed']:return {'mode':'conflict','pin':latest,'reason':'parser_round_latest_proof'}
        return {'mode':'publish','pin':latest,'prior':prior,'proof':proof}
    def _preflight(self,p,v):
        bind,data,peers,contract,rule,b=self._frozen_candidate(p,v)
        basis=self._latest_plan(p,v,bind,data,rule)
        need(basis['mode']=='publish' and (v.get('publication_basis') is None or basis==v['publication_basis']),'parser_round_latest_proof')
        current=basis['pin'];rules=self._overlay(current)['rules'];rules['parsers'].append(rule)
        merged=RuleSet.from_dict(rules).to_dict();pin,artifact=self._pin(current['baseline_pin'],merged,current['overlay_id'])
        return bind,data,peers,contract,rule,b,merged,pin,artifact
    def _publication_busy(self,rid):
        with self.session.atomic() as db:
            rows=db.execute('SELECT round_id FROM stand_parser_round WHERE scope=? AND source=? AND operator_id=? AND round_id<>?',(*self.key,rid)).fetchall()
            for row in rows:
                _,v,_=self._row(db,row[0])
                if v['state'] in ('publishing','assembled','activating') or v['state']=='needs_reconcile' and v.get('reason') in ('parser_round_publication_uncertain','parser_round_activation_uncertain'):return True
        return False
    def publish(self,rid,*,authorize):
        need(authorize is True,'parser_round_approval');p,v,_=self._get(rid)
        if v['state'] not in ('staged','publishing'):return self.status(rid)
        if v['state']=='staged':
            if self._publication_busy(rid):return self.status(rid)
            bind,data,_,_,rule,_=self._frozen_candidate(p,v)
            basis=self._latest_plan(p,v,bind,data,rule)
            if basis['mode']=='reuse':
                self._save(p,v,state='reused',reuse=basis);return self.status(rid)
            if basis['mode']=='conflict':
                self._save(p,v,state='blocked',reason=basis['reason'],publication_basis=basis);return self.status(rid)
            v=self._save(p,v,state='publishing',publication_basis=basis)
        try:
            bind,data,peers,contract,rule,b,merged,pin,artifact=self._preflight(p,v)
            with StandResearch(self.stand) as svc:
                basis=v.get('publication_basis') or {'pin':p['previous_pin'],'prior':v['prior_assembly'],'proof':v['proof']};previous=basis['pin'];prior=self._prior(previous,svc);need(prior==basis['prior'],'parser_round_prior')
                writer=svc._actor('parser','researcher');publisher=svc._actor('parser','publisher');doc={'target':rule['id'],'cases':data['controls']+data['blind_controls']};dig=content_digest(doc)
                evidence=writer.record_evidence('controls.'+dig,kind='controls',content=doc,operation_id='freeze.'+dig);svc._trust(evidence,'owner_controls')
                release=writer.stage(kind='rule',id=rule['id'],version=rule['version'],title=rule['id'],description='Explicit reviewed parser-only round',tags=[self.stand.source],content=rule,evidence=[evidence],operation_id='stage.'+rid)
                need(writer.head('rule',rule['id']) in (None,release),'parser_round_head');publisher.publish(release,expected_head=None,operation_id='publish.'+rid)
                need(writer.head('rule',rule['id'])==release and svc.reader.read(release)['content']==rule,'parser_round_release')
                with self.bridge._domain(bind,data,peers,contract) as d:self.stand.reconciler.bind_publication(b[1]['task_id'],writer,release,read_validated_rule=d.rule_for_candidate)
                refs=[*prior['rule_refs'],release];closure=[*prior['closure'],release]
                record={'pin':pin,'rules':merged,'artifact':artifact,'rule_refs':refs,'closure':closure,'proof':basis['proof']}
                provisional=self._overlay(previous).get('provisional_rules')
                if provisional:record['provisional_rules']=provisional
                with self.session.atomic() as db:
                    old=db.execute('SELECT body,digest FROM stand_parser_overlays WHERE scope=? AND source=? AND operator_id=? AND overlay_id=?',(*self.key,pin['overlay_id'])).fetchone()
                    if old:need(load_json(old['body'])==record and old['digest']==content_digest(record),'parser_round_overlay_conflict')
                    else:db.execute('INSERT INTO stand_parser_overlays VALUES(?,?,?,?,?,?)',(*self.key,pin['overlay_id'],js(record),content_digest(record)))
                need(self.active_parser_pin()==previous and self.stand.active_pin()==previous['baseline_pin'],'parser_round_overlay_pointer')
                self._save(p,v,state='assembled',release_ref=release,assembly={'pin':pin,'previous_pin':previous,'rule_refs':refs,'closure':closure,'proof_digest':content_digest(basis['proof'])})
        except Exception:self._save(p,v,state='needs_reconcile',reason='parser_round_publication_uncertain')
        return self.status(rid)
    def activate(self,rid,*,authorize):
        need(authorize is True,'parser_round_approval');p,v,_=self._get(rid)
        if v['state'] not in ('assembled','activating'):return self.status(rid)
        try:
            s=self.stand;assembly=v['assembly'];target=assembly['pin'];previous=assembly['previous_pin'];need(previous==(v.get('publication_basis') or {'pin':p['previous_pin']})['pin'],'parser_round_overlay_integrity');record=self._overlay(target)
            need(record['rule_refs']==assembly['rule_refs'] and record['closure']==assembly['closure'] and content_digest(record['proof'])==assembly['proof_digest'] and s.active_pin()==previous['baseline_pin'],'parser_round_overlay_integrity')
            with StandResearch(s,existing_knowledge=True) as svc:
                for r in assembly['closure']:need(svc.reader.head(r['kind'],r['id'],domain=r['domain'])==r,'parser_round_release_stale')
                if v['state']=='assembled':
                    self._preflight(p,v);v=self._save(p,v,state='activating',activation_op=op(['parser-round',rid,target]))
                operation=v['activation_op'];expected={'previous_pin':previous,'pin':target}
                with self.session.atomic() as db:old=db.execute('SELECT body,digest FROM stand_parser_overlay_operations WHERE scope=? AND source=? AND operator_id=? AND operation=?',(*self.key,operation)).fetchone()
                if old is None:
                    self._preflight(p,v);need(now()<p['expires_at_epoch'] and self.active_parser_pin()==previous,'parser_round_pin')
                    with self.session.atomic() as db:
                        # Exclusive RuntimeStand owner lock and atomic pointer/operation receipt.
                        current=db.execute('SELECT overlay_id FROM stand_parser_overlay_active WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()
                        need((current is None and previous['previous_overlay_id'] is None) or (current is not None and current[0]==previous['overlay_id']),'parser_round_cas')
                        db.execute('INSERT INTO stand_parser_overlay_active VALUES(?,?,?,?) ON CONFLICT(scope,source,operator_id) DO UPDATE SET overlay_id=excluded.overlay_id',(*self.key,target['overlay_id']))
                        db.execute('INSERT INTO stand_parser_overlay_operations VALUES(?,?,?,?,?,?)',(*self.key,operation,js(expected),content_digest(expected)))
                else:need(load_json(old['body'])==expected and old['digest']==content_digest(expected),'parser_round_activation_conflict')
                need(self.active_parser_pin()==target and s.active_pin()==previous['baseline_pin'],'parser_round_activation')
                self._save(p,v,state='active')
        except Exception:self._save(p,v,state='needs_reconcile',reason='parser_round_activation_uncertain')
        return self.status(rid)
    def revoke(self,rid,*,authorize):
        need(authorize is True,'parser_round_approval');p,v,_=self._get(rid)
        need(v['state'] not in ('publishing','assembled','activating') and not (v['state']=='needs_reconcile' and v.get('reason') in ('parser_round_publication_uncertain','parser_round_activation_uncertain')),'parser_round_publication_reconcile');self._save(p,v,state='revoked',reason='operator_revoked_pointer_not_changed');return self.status(rid)
    def parse_active(self,records):
        """Trusted local raw parser-only replay, one bounded batch, no effects."""
        pin=self.active_parser_pin();record=self._overlay(pin)
        if record['closure']:
            with StandResearch(self.stand,existing_knowledge=True) as svc:self._prior(pin,svc)
        got=_preview(self.stand,record['rules'],records)
        need(self.active_parser_pin()==pin,'parser_round_pin');return {'pin':pin,'rows':got}
    def status(self,rid):
        p,v,_=self._get(rid)
        return {'format':FORMAT,**self.identity,'receipt':v,'active_pin':self.active_parser_pin(),'f07_active_pin':self.stand.active_pin(),'external_model_calls':None if p.get('transport') in HTTPS_MODES else 0,'parser_only':True,'normalization_authority':False,'feedback_resolution_claim':False}
