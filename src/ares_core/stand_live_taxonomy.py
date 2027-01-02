"""Owner-reviewed derived live Taxonomy case over exact published K01 dependencies.
No automatic publication or activation. Raw independent controls stay local; the
model sees only authorized typed upstream envelopes and the domain tool surface.
"""
from __future__ import annotations
import argparse,os,time
from copy import deepcopy
from contextlib import contextmanager
from datetime import datetime,timezone
from pathlib import Path
from uuid import uuid4,UUID
from .contracts import canonical_json,content_digest,digest_bytes,load_json,validate_id,validate_contract
from ._f04 import timestamp
from .compiler import compile_bundle,compile_parser_preview
from .domains import RuleSet
from .domains.rules import ref
from .downstream_checks import check_samples,candidate_view
from .downstream_research import DownstreamResearchDomain,_report
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits
from .gateway import Limits,ModelGateway
from .provider_egress_gate import resource
from .knowledge_pilot import _Policy
from .orchestration import LocalWorkflow
from .parser_study import _witness
from .scheduler import Scheduler
from .stand_downstream_https import DerivedHTTPSHost,DerivedBridge,approve_domain
from .stand_family_parser import budget_check
from .stand_learning import need,js
from .stand_research import StandResearch,_read_private,_document
from .runtime_stand import RuntimeStand,_private_dir
from .research_reconcile import TaskPlan
from .live_derived_contract import FORMAT as DERIVED_FORMAT,check_source
from .mp_xp_export import compile_xp
from .bundle_registry import BundleError
FORMAT='ares.stand.live-taxonomy-case/1'
FIELDS=set('format scope source operator_id case_id parser_release_ref normalization_release_ref normalization_case_id normalization_proof_digest feedback_ref normalization_gate_digest catalog_refs base_pin rule_id rule_version training validation blind upstream_examples budget derived_approval_digest parent_policy_digest expires_at_ms'.split())
SCHEMA='''CREATE TABLE IF NOT EXISTS stand_live_taxonomy_case(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,case_id TEXT NOT NULL,plan_sha256 TEXT NOT NULL,plan_digest TEXT NOT NULL,receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,case_id))'''

def uid():return str(uuid4())
def now_ms():return time.time_ns()//1000000
def _controls(rows):return [{k:r[k] for k in ('id','category','upstream','expected')} for r in rows]
def _training(rows):return [r['upstream'] for r in rows]
def _append_exact(group,row):
    found=[x for x in group if x['id']==row['id']]
    need(not found or found==[row],'live_taxonomy_native_conflict')
    if not found:group.append(deepcopy(row))
def _expected(row):
    e=row['expected'];ds=row['upstream']['stage']['diagnostics']+e['diagnostics']
    if e['outcome']!='classified':
        expected={'outcome':'taxonomy_error','diagnostics':ds}
        if 'full_expected' in row:
            full=row['full_expected'];need(type(full) is dict and all(full.get(k)==v for k,v in expected.items()),'live_taxonomy_full_expectation');return full
        return expected
    expected={'outcome':'complete','diagnostics':ds,'core':e['core'],'modules':e['modules'] if 'modules' in e else [e['module']]}
    if 'full_expected' in row:
        full=row['full_expected'];need(type(full) is dict and all(full.get(k)==v for k,v in expected.items()),'live_taxonomy_full_expectation');return full
    return expected

def compile_taxonomy_xp(view,rule,mapping):
    need(type(mapping) is dict and mapping.get('class_filter',{}).get('taxonomy')==ref(rule),'live_taxonomy_xp_pin')
    return compile_xp(view,mapping)

class StandTaxonomy:
    def __init__(self,stand):
        self.stand=stand;self.session=stand.session;self.identity={k:getattr(stand,k) for k in ('scope','source','operator_id')};self.key=(self.session.scope_key,stand.source,stand.operator_id)
        self.root=stand.root/'taxonomy';self.root.mkdir(mode=0o700,exist_ok=True);_private_dir(self.root);self.session.authorize('taxonomy.live.journal')
        with self.session.atomic() as db:db.execute(SCHEMA)
    def _plan(self,cid):return self.root/('plan.'+validate_id(cid)+'.json')
    def _row(self,db,cid):
        r=db.execute('SELECT * FROM stand_live_taxonomy_case WHERE scope=? AND source=? AND operator_id=? AND case_id=?',(*self.key,validate_id(cid))).fetchone()
        if r is None:return None
        v=load_json(r['receipt']);need(content_digest(v)==r['receipt_digest'],'live_taxonomy_receipt_integrity');return r,v
    def _get(self,cid):
        with self.session.atomic() as db:row=self._row(db,cid)
        need(row is not None,'live_taxonomy_missing');r,v=row;body=_read_private(self._plan(cid));p=_document(body,r['plan_sha256'])
        need(content_digest(p)==r['plan_digest'] and p['case_id']==cid,'live_taxonomy_plan_integrity');return p,v,r['plan_sha256']
    def _save(self,p,before,**changes):
        v={**before,**changes}
        with self.session.atomic() as db:
            r=self._row(db,p['case_id']);need(r is not None and r[1]==before,'live_taxonomy_case_conflict')
            db.execute('UPDATE stand_live_taxonomy_case SET receipt=?,receipt_digest=? WHERE scope=? AND source=? AND operator_id=? AND case_id=?',(js(v),content_digest(v),*self.key,p['case_id']))
        return v
    def _write(self,cid,body):
        path=self._plan(cid)
        try:fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        except FileExistsError:need(_read_private(path)==body,'live_taxonomy_plan_conflict');return
        with os.fdopen(fd,'wb') as f:f.write(body);f.flush();os.fsync(f.fileno())
        fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
    def _validate(self,p):
        need(type(p) is dict and set(p)==FIELDS and p['format']==FORMAT and all(p[k]==v for k,v in self.identity.items()) and p['base_pin']==self.stand.active_pin() and type(p['expires_at_ms']) is int and now_ms()<p['expires_at_ms'],'live_taxonomy_policy')
        validate_id(p['case_id']);validate_id(p['normalization_case_id']);need(validate_contract('VersionRef',p['feedback_ref'])==p['feedback_ref'] and p['feedback_ref']['entity']['scope']==self.stand.scope,'live_taxonomy_feedback');budget_check(p['budget'],scripted=False)
        for k in ('parent_policy_digest','derived_approval_digest','normalization_gate_digest','normalization_proof_digest'):
            need(type(p[k]) is str and len(p[k])==64 and all(c in '0123456789abcdef' for c in p[k]),'live_taxonomy_digest')
        seen=set();oids=set()
        for lane in ('training','validation','blind'):
            rows=p[lane];need(type(rows) is list and bool(rows),'live_taxonomy_lane')
            for x in rows:
                need(type(x) is dict and set(x) in (({'raw','upstream'},) if lane=='training' else ({'id','category','raw','upstream','expected'},{'id','category','raw','upstream','expected','full_expected'})) and type(x['raw']) is str,'live_taxonomy_row')
                d=digest_bytes(x['raw'].encode());oid=x['upstream']['observation_id'];need(d not in seen and oid not in oids,'live_taxonomy_overlap');seen.add(d);oids.add(oid)
        need(type(p['upstream_examples']) is list and bool(p['upstream_examples']),'live_taxonomy_upstream_negative_controls')
        for x in p['upstream_examples']:
            need(type(x) is dict and set(x)=={'id','category','raw','scope','source','observation_id','expected'} and x['scope']==self.stand.scope and x['source']==self.stand.source and x['category']=='negative' and x['expected'].get('outcome') in ('normalization_error','unknown_format','parser_error','ambiguous_parser'),'live_taxonomy_upstream_negative_controls')
            d=digest_bytes(x['raw'].encode());need(d not in seen and x['observation_id'] not in oids,'live_taxonomy_overlap');seen.add(d);oids.add(x['observation_id'])
        need(len(p['training'])<=16 and len(p['validation'])+len(p['blind'])<=128,'live_taxonomy_bounds')
    def _current(self,p,svc):
        self._validate(p);writer=svc._actor('taxonomy','researcher');reader=svc.reader
        pr=p['parser_release_ref'];nr=p['normalization_release_ref']
        for r in [pr,nr,*p['catalog_refs']]:
            need(reader.head(r['kind'],r['id'],domain=r['domain'])==r,'live_taxonomy_stale_release');g=reader.release_receipt(r);need(g['passed'] is True and all(g['checks'].values()),'live_taxonomy_upstream_gate')
        ng=reader.release_receipt(nr);need(content_digest(ng)==p['normalization_gate_digest'],'live_taxonomy_normalization_receipt')
        from .stand_live_normalization import read_normalization_handoff
        handoff=read_normalization_handoff(self.stand,p['normalization_case_id'],reader)
        need(handoff['parser_release_ref']==pr and handoff['normalization_release_ref']==nr and handoff['normalization_proof_digest']==p['normalization_proof_digest'] and handoff['native_parity'] is True and handoff['semantic_controls_verified'] is True and handoff['activation_authority'] is False,'live_taxonomy_normalization_handoff')
        member=self.stand.reconciler.task_binding(handoff['task_id']);need(member=={'source':self.stand.source,'feedback_ref':p['feedback_ref'],'owner_domain':'normalization'},'live_taxonomy_feedback_binding')
        n=writer.read(nr);parser=writer.read(pr)
        need(nr['domain']=='normalization' and pr['domain']=='parser' and nr['kind']==pr['kind']=='rule' and pr in n['dependencies'] and n['content']['parser']==ref(parser['content']),'live_taxonomy_dependency')
        need(parser['content']['source']==self.stand.source,'live_taxonomy_source');return writer
    @contextmanager
    def _domain(self,p,svc):
        writer=self._current(p,svc);d=DownstreamResearchDomain(writer,owner='taxonomy',rule_id=p['rule_id'],version=p['rule_version'],upstream_ref=p['normalization_release_ref'],catalog_refs=p['catalog_refs'],training=_training(p['training']),frozen=_controls(p['validation']),state_path=self.root/('domain.'+p['case_id']+'.db'),allow_model_material=True,typed_requirements=True)
        try:
            up,parser,cat=d._authorized();check_samples('taxonomy',_training(p['training']),_controls(p['validation']+p['blind']),p['normalization_release_ref'],up,parser,catalog=cat)
            # Native parser and exact pinned normalization recompute the input
            # envelopes; no fabricated model teaching stage is accepted.
            art=compile_parser_preview([parser],parser_components=d._parser_components)
            rows=p['training']+p['validation']+p['blind']
            actual=self.stand.runtime._call('parse-preview',art,[{'scope':self.stand.scope,'source':self.stand.source,'observation_id':x['upstream']['observation_id'],'raw':x['raw']} for x in rows])
            need(len(actual)==len(rows),'live_taxonomy_upstream_preview')
            from .normalization_native_preview import native_normalization_stage
            stages,_=native_normalization_stage(self.stand.runtime,self.stand.scope,parser,up,p['parser_release_ref'],[{'scope':self.stand.scope,'upstream_ref':p['parser_release_ref'],'observation_id':x['upstream']['observation_id'],'stage':y} for x,y in zip(rows,actual)],parser_components=d._parser_components)
            for x,y in zip(rows,stages):need(y==x['upstream']['stage'],'live_taxonomy_upstream_preview')
            yield d,writer
        finally:d.close()
    def approve(self,body,sha,*,authorize):
        need(authorize is True,'live_taxonomy_approval');self.session.authorize('taxonomy.live.approve');p=_document(body,sha);self._validate(p)
        with StandResearch(self.stand,existing_knowledge=True) as svc,self._domain(p,svc):pass
        self._write(p['case_id'],body)
        v={'state':'approved','task_id':None,'candidate_ref':None,'candidate_digest':None,'release_ref':None,'proof':None,'trace':None,'reason':None,'xp':None}
        with self.session.atomic() as db:
            old=self._row(db,p['case_id'])
            if old:need(old[0]['plan_sha256']==sha and old[0]['plan_digest']==content_digest(p),'live_taxonomy_conflict')
            else:db.execute('INSERT INTO stand_live_taxonomy_case VALUES(?,?,?,?,?,?,?,?)',(*self.key,p['case_id'],sha,content_digest(p),js(v),content_digest(v)))
        return self.status(p['case_id'])
    def status(self,cid):
        p,v,_=self._get(cid);return {'format':FORMAT,**self.identity,'case_id':cid,'plan_digest':content_digest(p),**v,'publication_authority':False,'published':v['state']=='published','activation_authority':False,'xp_sdk_verified':False}
    def _native_material(self,p,d,rule):
        up,parser,cat=d._authorized();single=candidate_view('taxonomy',rule,up,parser,cat,parser_components=d._parser_components)
        merged=deepcopy(self.stand.bundles.rules(p['base_pin']));suite=deepcopy(self.stand.bundles.evidence(p['base_pin'])['examples'])
        for group,rs in single.to_dict().items():
            for r in rs:_append_exact(merged.setdefault(group,[]),r)
        suite.extend(deepcopy(p['upstream_examples']))
        for x in p['validation']+p['blind']:
            suite.append({'id':'taxonomy.'+content_digest([p['case_id'],x['id'],x['upstream']['observation_id']])[:32],'category':x['category'],'scope':self.stand.scope,'source':self.stand.source,'observation_id':x['upstream']['observation_id'],'raw':x['raw'],'expected':_expected(x)})
        return RuleSet.from_dict(merged),suite
    def _native_gate(self,p,d,rule):
        rules,suite=self._native_material(p,d,rule)
        b=compile_bundle(rules,suite,previous_bundle_id=p['base_pin']['bundle_id']);result=self.stand.runtime.gate(b,suite)
        need(result['passed'] is True and len(result['checks'])==len(suite) and all(x['passed'] for x in result['checks']),'live_taxonomy_native_gate')
        return {'bundle_id':b['manifest']['bundle_id'],'examples_digest':b['manifest']['examples_digest'],'report_digest':content_digest(result),'passed':True,'rows':len(suite)}
    def run(self,cid,secret_directory,*,authorize):
        need(authorize is True,'live_taxonomy_approval');self.session.authorize('taxonomy.live.run');p,v,sha=self._get(cid)
        if v['state']=='running':self._save(p,v,state='needs_reconcile',reason='lost_or_unconfirmed_task');return self.status(cid)
        if v['state']!='approved':return self.status(cid)
        with StandResearch(self.stand,existing_knowledge=True) as svc,self._domain(p,svc) as (domain,writer):
            b=budget_check(p['budget'],scripted=False);end=min(p['expires_at_ms'],now_ms()+1000*b['lease_seconds']);until=timestamp(datetime.fromtimestamp(end/1000,timezone.utc));material_digest=content_digest({k:p[k] for k in ('training','validation','blind')})
            source={**self.identity,'format':DERIVED_FORMAT,'domain':'taxonomy','parent_policy_digest':p['parent_policy_digest'],'case_id':cid,'upstream_ref':p['normalization_release_ref'],'material_digest':material_digest,'expires_at_ms':end}
            # Recheck exact plan, current releases, active baseline, and current
            # K04 controlled evidence on each provider handoff.
            def current():
                cp,cv,_=self._get(cid);need(cp==p and cv['state']=='running' and now_ms()<end,'live_taxonomy_changed');self._current(p,svc);domain._authorized();return True
            def context_guard(env):
                encoded=canonical_json(env['view'])
                return all(canonical_json(x['raw']) not in encoded for lane in ('training','validation','blind','upstream_examples') for x in p[lane]) and all(canonical_json(x['upstream']['stage']) not in encoded for lane in ('validation','blind') for x in p[lane])
            with DerivedHTTPSHost(self.stand,domain='taxonomy',approval_digest=p['derived_approval_digest'],secret_directory=secret_directory,source=source,current=current,plan_sha256=sha,suite_sha256=content_digest([p['validation'],p['blind'],p['upstream_examples']]),authorize=True,context_guard=context_guard) as host:
                with self.session.atomic() as db:ep,plan,_,_,_=host.gate._current(db)
                need(b['max_output_tokens']<=plan.max_completion_tokens and b['max_input_tokens']+b['max_output_tokens']<=plan.context_tokens and end-now_ms()>1000*(host.provider.config.timeout_seconds+5),'live_taxonomy_budget')
                sch=Scheduler(self.session);gateway=ModelGateway(self.session,sch,providers={resource(host.provider.account_id):host.provider},context_access=host.provider.access,platform_admin=True,lease_seconds=host.provider.config.timeout_seconds+20)
                li=Limits(1,min(b['model_calls'],ep['max_handoffs']),min(b['model_calls']*b['max_input_tokens'],ep['max_input_total']),min(b['model_calls']*b['max_output_tokens'],ep['max_output_total']),ep['max_cost'])
                route=gateway.install_route(host.route_policy(uid(),li));workflow=LocalWorkflow(self.session,sch,gateway)
                t=self.stand.reconciler.related_task(p['feedback_ref']['entity']['id'],'taxonomy',TaskPlan.for_domain(domain));tid=t['task_id'];need(t['state']=='REQUESTED' and t['trigger_ref']==p['feedback_ref'] and t['input_refs']==domain.task_inputs,'live_taxonomy_task_binding');v=self._save(p,v,state='running',task_id=tid)
                try:
                    t=self.session.transition_task(tid,'READY',expected_revision=t['revision'],operation_id=uid());tr={'kind':'task','id':tid,'scope':self.stand.scope};host.bind(tr,route,available_until=until)
                    worker=self.stand.store.session(self.stand.scope,uid(),roles=('worker','domain'),domain='taxonomy');pol=_Policy(tr,worker.principal_id,self.session.principal_id,route,domain);adm=sch.start(tid,uid(),expected_revision=t['revision'],operation_id=uid(),ttl_seconds=max(1,(end-now_ms())//1000),executor_id=worker.principal_id)
                    bridge=DerivedBridge(workflow,host.material,domain,adm,route,host.provider,policy=pol,max_input_tokens=b['max_input_tokens'],max_output_tokens=b['max_output_tokens'])
                    engine=AgentEngine(worker,domain,bridge,policy=pol,limits=EngineLimits(max_model_calls=b['model_calls'],max_tool_calls=b['tool_calls'],max_parallel_reads=1,context_results=b['context_results'],context_evidence=b['context_evidence'],max_corrections=b['max_corrections']))
                    remaining=b['max_steps']
                    while remaining>0:
                        step=min(64,remaining);workflow.run_engine(engine,tid,adm,max_steps=step);remaining-=step
                        if self.session.get_task(tid)['state'] not in ('RUNNING','VALIDATING','VALIDATED'):break
                    t=self.session.get_task(tid);cp=(self.session.get_checkpoint(tid) or {}).get('checkpoint',{'outcomes':[],'model_calls':0,'tool_calls':0});calls=workflow.reconcile(tid)['calls'];witness=_witness(self.session,domain,host.material,route,tr,cp,history_limit=b['model_calls'])
                    trace={'digest':content_digest(witness),'calls':len(calls),'model_calls':cp['model_calls'],'tool_calls':cp['tool_calls'],'tools':[{'tool':x['tool'],'status':x['status']} for x in witness['tools']],'feedback_slots':[x['data']['feedback_slot'] for x in witness['tools'] if x['tool']=='taxonomy.report_feedback' and x['status']=='success'],'requirement_proposals':[r for x in cp['outcomes'] if x['tool_id']=='taxonomy.propose_requirement' and x['status']=='success' for r in x.get('evidence_refs',[]) if r.get('entity',{}).get('kind')=='requirement_proposal'],'unsettled_calls':sum(c['state'] not in ('settled','released') for c in calls),'task_state':t['state']}
                    if t['state']!='SUCCEEDED' or len(t['result_refs'])!=1 or trace['unsettled_calls'] or self.session.list_pending_effects(tid):
                        v=self._save(p,v,state='needs_reconcile' if trace['unsettled_calls'] or self.session.list_pending_effects(tid) else 'blocked',reason='taxonomy_not_proved',trace=trace);return self.status(cid)
                    current();selected=writer.resolve_version(t['result_refs'][0]);rec=writer.read_candidate(selected);rule=rec['content'];up,parser,cat=domain._authorized()
                    valid=_report('taxonomy',rule,up,parser,cat,_controls(p['validation']),parser_components=domain._parser_components);blind=_report('taxonomy',rule,up,parser,cat,_controls(p['blind']),parser_components=domain._parser_components)
                    if not (valid['passed'] and blind['passed']):self._save(p,v,state='blocked',reason='taxonomy_independent_controls_failed',trace=trace);return self.status(cid)
                    try:native=self._native_gate(p,domain,rule)
                    except Exception:self._save(p,v,state='blocked',reason='taxonomy_native_gate_failed',trace=trace);return self.status(cid)
                    current();self._save(p,v,state='staged',candidate_ref=selected,candidate_digest=content_digest(rule),trace=trace,proof={'validation':True,'blind':True,'controls_ref':domain.controls_ref,'native':native})
                except Exception:self._save(p,v,state='needs_reconcile',reason='taxonomy_effect_unconfirmed')
        return self.status(cid)
    def native_evidence(self,cid,*,authorize):
        need(authorize is True,'live_taxonomy_native_read_approval');self.session.authorize('taxonomy.live.native_evidence');p,v,_=self._get(cid)
        need(v['state'] in ('staged','published') and v['proof']['native']['passed'],'live_taxonomy_candidate_unproved')
        with StandResearch(self.stand,existing_knowledge=True) as svc,self._domain(p,svc) as (domain,writer):
            rule=writer.read_candidate(v['candidate_ref'])['content'];need(content_digest(rule)==v['candidate_digest'],'live_taxonomy_candidate_changed')
            rules,suite=self._native_material(p,domain,rule);proof=self._native_gate(p,domain,rule);need(proof==v['proof']['native'],'live_taxonomy_native_changed')
            return {'rules':rules.to_dict(),'examples':suite,'proof':proof,'base_pin':p['base_pin']}
    def publish(self,cid,*,authorize):
        need(authorize is True,'live_taxonomy_publication_approval');self.session.authorize('taxonomy.live.publish');p,v,_=self._get(cid)
        need(v['state'] in ('staged','publishing','published') and v['proof']['native']['passed'] and v['proof']['blind'] and v['proof']['validation'],'live_taxonomy_candidate_unproved')
        with StandResearch(self.stand,existing_knowledge=True) as svc,self._domain(p,svc) as (domain,writer):
            t=self.session.get_task(v['task_id']);need(t['state']=='SUCCEEDED' and len(t['result_refs'])==1 and writer.resolve_version(t['result_refs'][0])==v['candidate_ref'] and self.stand.reconciler.task_binding(v['task_id'])=={'source':self.stand.source,'feedback_ref':p['feedback_ref'],'owner_domain':'taxonomy'},'live_taxonomy_terminal')
            rule=writer.read_candidate(v['candidate_ref'])['content'];need(content_digest(rule)==v['candidate_digest'],'live_taxonomy_candidate_changed')
            up,parser,cat=domain._authorized();need(_report('taxonomy',rule,up,parser,cat,_controls(p['validation']),parser_components=domain._parser_components)['passed'] and _report('taxonomy',rule,up,parser,cat,_controls(p['blind']),parser_components=domain._parser_components)['passed'] and self._native_gate(p,domain,rule)==v['proof']['native'],'live_taxonomy_publication_proof_changed')
            if v['state']=='published':need(svc.reader.head('rule',v['release_ref']['id'],domain='taxonomy')==v['release_ref'],'live_taxonomy_release_changed');return self.status(cid)
            if v['state']=='staged':v=self._save(p,v,state='publishing')
            svc._trust(domain.controls_ref,'owner_controls');release=self.stand.reconciler.publish_terminal(v['task_id'],writer,svc._actor('taxonomy','publisher'),expected_head=None)
            need(release==v['candidate_ref'],'live_taxonomy_release_changed');self._save(p,v,state='published',release_ref=release)
        return self.status(cid)
    def compile_xp_candidate(self,cid,body,sha,*,authorize):
        need(authorize is True,'live_taxonomy_xp_approval');p,v,_=self._get(cid);need(v['state'] in ('staged','published') and v['proof']['native']['passed'],'live_taxonomy_candidate_unproved');mapping=_document(body,sha)
        with StandResearch(self.stand,existing_knowledge=True) as svc,self._domain(p,svc) as (domain,writer):
            rule=writer.read_candidate(v['candidate_ref'])['content'];need(content_digest(rule)==v['candidate_digest'],'live_taxonomy_candidate_changed');up,parser,cat=domain._authorized();view=candidate_view('taxonomy',rule,up,parser,cat,parser_components=domain._parser_components)
            try:result=compile_taxonomy_xp(view,rule,mapping)
            except BundleError:self._save(p,v,xp={'state':'unsupported_or_invalid','sdk_verified':False});return self.status(cid)
            digest=digest_bytes(result.encode());out=self.root/('xp.'+cid+'.txt')
            try:fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            except FileExistsError:need(_read_private(out)==result.encode(),'live_taxonomy_xp_conflict')
            else:
                with os.fdopen(fd,'wb') as f:f.write(result.encode());f.flush();os.fsync(f.fileno())
            self._save(p,v,xp={'state':'compiled_candidate_only','sha256':digest,'mapping_sha256':sha,'sdk_verified':False})
        return self.status(cid)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--root',type=Path,required=True);p.add_argument('--runtime',type=Path);sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('approve');a.add_argument('--plan',type=Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--approve-independent-taxonomy-controls',action='store_true',required=True)
    r=sub.add_parser('run');r.add_argument('case_id');r.add_argument('--secret-directory',type=Path,required=True);r.add_argument('--approve-derived-neuraldeep',action='store_true',required=True)
    s=sub.add_parser('status');s.add_argument('case_id')
    pub=sub.add_parser('publish');pub.add_argument('case_id');pub.add_argument('--approve-taxonomy-k01-publication',action='store_true',required=True)
    x=sub.add_parser('compile-xp');x.add_argument('case_id');x.add_argument('--mapping',type=Path,required=True);x.add_argument('--sha256',required=True);x.add_argument('--approve-xp-candidate',action='store_true',required=True)
    a=p.parse_args(argv)
    try:
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as stand:
            svc=StandTaxonomy(stand)
            if a.command=='approve':result=svc.approve(_read_private(a.plan),a.sha256,authorize=True)
            elif a.command=='run':result=svc.run(a.case_id,a.secret_directory,authorize=True)
            elif a.command=='publish':result=svc.publish(a.case_id,authorize=True)
            elif a.command=='compile-xp':result=svc.compile_xp_candidate(a.case_id,_read_private(a.mapping),a.sha256,authorize=True)
            else:result=svc.status(a.case_id)
            print(canonical_json(result).decode());return 0 if result['state'] not in ('blocked','needs_reconcile') else 1
    except Exception:
        print('taxonomy.case_refused_or_unavailable',file=__import__('sys').stderr);return 1
if __name__=='__main__':raise SystemExit(main())
