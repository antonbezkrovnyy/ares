"""Private synthetic-only execution proof for frozen semantic evidence.

The disposable scratch K01 releases are necessary to exercise the existing
K04 domain's published-dependency contract. Nothing is published/admitted
to the source stand, no model network route or activation exists here.
"""
from __future__ import annotations
from contextlib import ExitStack
from copy import deepcopy
from datetime import datetime,timezone
from pathlib import Path
from uuid import uuid4

from ._f04 import timestamp
from .contracts import canonical_json,content_digest
from .compiler import compile_parser_preview,compile_bundle
from .domains import RuleSet,normalize
from .domains.rules import ref
from .downstream_checks import check_samples,_normalized_view
from .downstream_research import DownstreamResearchDomain,_report,verify_staged
from .engine import AgentEngine
from .engine_types import Limits as EngineLimits
from .f07_pilot import RustRuntime
from .gateway import ModelGateway,Limits,RoutePolicy
from .knowledge_pilot import _Policy
from .knowledge_registry import KnowledgeRegistry
from .orchestration import LocalWorkflow
from .parser_controls import MAX_CONTROLS,parser_publication_gate
from .parser_study import _witness
from .research_gateway import ResearchScriptProvider,ResearchBridge
from .research_material import ResearchMaterial
from .scheduler import Scheduler
from .state import SQLiteStateStore
from .stand_family_parser import budget_check
from .stand_family_semantic import OWNERS,CATALOGS,expected_full
from .stand_learning import need,now
from .runtime_stand import _private_dir

FORMAT='ares.local.stand.family-semantic-fixture/1.0.0'

def uid():return str(uuid4())


def _drive_owner(root,writer,publisher,owner,rule_id,upstream_ref,catalog_refs,training,validation,blind,decide,budget,trusted_controls,deadline,live,*,publish):
    """Actual F02/F03/F04 using the existing K04 domain in one scratch owner state."""
    scope=writer.scope
    need(scope==publisher.scope and writer.domain==publisher.domain==owner,'family_semantic_fixture_scope')
    root.mkdir(mode=0o700)
    with ExitStack() as stack:
        domain=DownstreamResearchDomain(writer,owner=owner,rule_id=rule_id,upstream_ref=upstream_ref,
            catalog_refs=catalog_refs,training=training,frozen=validation,state_path=root/'owner.db',allow_model_material=True)
        stack.callback(domain.close)
        up,parser,cat=domain._authorized();check_samples(owner,training,blind,upstream_ref,up,parser,catalog=cat)
        blind_digest=content_digest(blind)
        store=stack.enter_context(SQLiteStateStore(root/'state.db'));session=store.session(scope,uid(),roles=('owner',))
        material=stack.enter_context(ResearchMaterial(root/'material.db',scope));scheduler=Scheduler(session,{'research':1})
        b=budget_check(budget);until=min(deadline,now()+b['lease_seconds']);need(until>now(),'family_semantic_fixture_expired')
        def checked(view):
            live();need(now()<until,'family_semantic_fixture_expired')
            serialized=canonical_json(view)
            need(all(canonical_json(row['upstream']['stage']) not in serialized for row in validation+blind),'family_semantic_fixture_withheld_exposure')
            answer=decide(deepcopy(view));live();need(now()<until,'family_semantic_fixture_expired')
            return answer
        provider=ResearchScriptProvider(material,checked);resource='semantic-scripted-local';gateway=ModelGateway(session,scheduler,providers={resource:provider},context_access=provider.access,platform_admin=True)
        lim=Limits(1,b['model_calls'],b['model_calls']*b['max_input_tokens'],b['model_calls']*b['max_output_tokens'],{'currency':'USD','amount':'0'})
        for dim,key in (('provider',resource),('tenant',scope['tenant_id']),('payer',provider.config.payer)):gateway.set_limits(dim,key,lim,expected_revision=0)
        route=gateway.install_route(RoutePolicy(uid(),owner,resource,provider.config.model,provider.config.route_kind,provider.config.payer,('synthetic',),lim))
        workflow=LocalWorkflow(session,scheduler,gateway)
        t=session.create_task(uid(),owner_domain=owner,kind=domain.task_type,operation_id=uid(),input_refs=domain.task_inputs,goal_criteria=domain.goal_criteria)
        tid=t['task_id'];t=session.transition_task(tid,'READY',expected_revision=t['revision'],operation_id=uid());tr={'kind':'task','id':tid,'scope':scope}
        material.authorize_task(tr,route,owner,synthetic_authorized=True,available_until=timestamp(datetime.fromtimestamp(until,timezone.utc)))
        try:
            worker=store.session(scope,uid(),roles=('worker','domain'),domain=owner);pol=_Policy(tr,worker.principal_id,session.principal_id,route,domain)
            lease=until-now();need(lease>0,'family_semantic_fixture_expired')
            adm=scheduler.start(tid,uid(),expected_revision=t['revision'],operation_id=uid(),ttl_seconds=lease,executor_id=worker.principal_id)
            bridge=ResearchBridge(workflow,material,domain,adm,route,provider,policy=pol,max_input_tokens=b['max_input_tokens'],max_output_tokens=b['max_output_tokens'])
            el=EngineLimits(max_model_calls=b['model_calls'],max_tool_calls=b['tool_calls'],max_parallel_reads=1,context_results=b['context_results'],context_evidence=b['context_evidence'],max_corrections=b['max_corrections'])
            workflow.run_engine(AgentEngine(worker,domain,bridge,policy=pol,limits=el),tid,adm,max_steps=b['max_steps'])
            t=session.get_task(tid);cp=session.get_checkpoint(tid)['checkpoint'];projection=workflow.reconcile(tid)
            trace=_witness(session,domain,material,route,tr,cp,history_limit=b['model_calls'])
            need(t['state']=='SUCCEEDED' and len(t['result_refs'])==1 and not session.list_pending_effects(tid)
                 and all(c['state']=='settled' for c in projection['calls']),'family_semantic_fixture_terminal')
            selected=writer.resolve_version(t['result_refs'][0]);rec=writer.read_candidate(selected);rule=rec['content']
            live();need(content_digest(blind)==blind_digest,'family_semantic_fixture_blind')
            validation_result=_report(owner,rule,up,parser,cat,validation);blind_result=_report(owner,rule,up,parser,cat,blind)
            proof={'validation':validation_result['passed'],'blind':blind_result['passed'],'validation_rows':len(validation),'blind_rows':len(blind),
                   'blind_digest':blind_digest,'trace_digest':content_digest(trace),'scripted_calls':len(projection['calls']),'tools':trace['tools'],
                   'candidate_digest':content_digest(rule),'task_state':t['state']}
            if not (proof['validation'] and proof['blind']):return {'state':'blocked','rule':None,'release':None,'proof':proof}
            need(domain.controls_ref in rec['evidence'],'family_semantic_fixture_controls');trusted_controls.append(domain.controls_ref)
            # K01's full gate is checked again by publish for the required
            # scratch dependency only. Taxonomy stays a private candidate.
            actual=None
            if publish:
                live();actual=publisher.publish(selected,expected_head=None,operation_id='semantic-fixture.'+selected['digest']);need(actual==selected,'family_semantic_fixture_publish')
            return {'state':'sandbox_published' if publish else 'candidate_only','rule':rule,'release':actual,'proof':proof}
        finally:material.revoke_task(tid)


class _View:
    def __init__(self,parser,normalizer):self.value={'parsers':[parser],'normalizers':[normalizer],'taxonomies':[]}
    def to_dict(self):return deepcopy(self.value)


def run_semantic_fixture(evidence,family,manifest_digest,root,decide,budgets,*,authorize,candidate_sink=None):
    """Trusted local synthetic test harness; fresh scratch root, no production route.

    An optional trusted owner-local sink receives exact candidate content
    only after the full native gate, never raw samples or scratch authority.
    """
    need(authorize is True and callable(decide) and (candidate_sink is None or callable(candidate_sink))
         and type(budgets) is dict and set(budgets)==set(OWNERS),'family_semantic_fixture_approval')
    evidence.session.authorize('family.semantic.fixture')
    material=evidence.materialize(family,manifest_digest,authorize=True);stand=evidence.stand
    p=material['policy'];parser=material['parser_rule'];peers=material['peers'];catalog=p['catalog'];scope=stand.scope
    deadline=min(p['expires_at_epoch'],*(x['sample']['expires'] for o in OWNERS for rows in material['lanes'][o].values() for x in rows))
    def live():
        need(now()<deadline and stand.active_pin()==material['pin'],'family_semantic_fixture_expired')
        current=evidence.materialize(family,manifest_digest,authorize=True)
        need(content_digest(current)==content_digest(material),'family_semantic_fixture_changed')
    live()
    root=Path(root).absolute()
    _private_dir(root.parent)
    resolved=root.resolve();source=stand.root.resolve()
    need(not root.exists() and not root.is_symlink() and source not in (resolved,*resolved.parents) and resolved not in source.parents,'family_semantic_fixture_root')
    root.mkdir(mode=0o700)
    native=RustRuntime(stand.runtime.binary,isolated_environment=True)
    artifact=compile_parser_preview([*peers,parser]);target=ref(parser)
    parsed={}
    def parser_envelope(row,upstream_ref):
        sample=row['sample'];key=sample['input_digest']
        if key not in parsed:
            actual=native._call('parse-preview',artifact,[{'raw':row['raw'],'scope':scope,'source':stand.source,'observation_id':sample['observation_id']}])
            need(type(actual) is list and len(actual)==1,'family_semantic_fixture_parser')
            x=actual[0]
            need(x['outcome']=='unique_match' and x['parser']==target and x['matched_parsers']==[target] and x['captures']==row['parser_expected']['captures'],'family_semantic_fixture_parser')
            parsed[key]=x
        return {'scope':scope,'upstream_ref':upstream_ref,'observation_id':sample['observation_id'],'stage':deepcopy(parsed[key])}

    trusted_parser=[];trusted_downstream=[];approved_catalog={}
    def gate(ctx):
        candidate=ctx['candidate'];r=candidate['ref']
        if r['domain']=='parser':return parser_publication_gate(ctx,trusted_controls=trusted_parser)
        if r['kind']=='rule':return verify_staged(ctx,trusted_controls=trusted_downstream)
        approved=approved_catalog.get((r['domain'],r['id']))
        passed=bool(approved is not None and candidate['content']==approved[0] and candidate['evidence']==[approved[1]]
                    and r['scope']==scope and r['kind']==approved[2] and not ctx['dependencies'] and not ctx['impacted'] and ctx['previous'] is None
                    and any(e['ref']==approved[1] and e['content']=={'purpose':'approved_semantic_schema','policy_digest':content_digest(p),'catalog_digest':content_digest(approved[0])} for e in ctx['evidence']))
        return {'passed':passed,'validator':'semantic.owner.schema/1','policy':'synthetic-scratch-only/1','checks':dict.fromkeys(('positive','negative','boundary','regression'),passed)}
    registry=KnowledgeRegistry(root/'scratch-knowledge.db',gate=gate)
    try:
        # Exact already independently verified parser evidence is replayed by
        # the genuine K01 parser publication gate in scratch. Prior active
        # peer regression is separately covered by the source parser proof
        # and the full merged native runtime gate below.
        writer=registry.session(scope,uid(),roles=('researcher',),domain='parser')
        publisher=registry.session(scope,uid(),roles=('publisher',),domain='parser')
        controls=material['parser_material']['controls']+material['parser_material']['blind_controls']
        need(len(controls)<=MAX_CONTROLS,'family_semantic_fixture_parser_controls')
        proof=writer.record_evidence(uid(),kind='controls',content={'target':parser['id'],'cases':controls},operation_id=uid());trusted_parser.append(proof)
        candidate=writer.stage(kind='rule',id=parser['id'],version=parser['version'],title='Synthetic proved parser',description='Disposable fixture dependency only.',tags=[],content=parser,evidence=[proof],operation_id=uid())
        p_ref=publisher.publish(candidate,expected_head=None,operation_id=uid());need(p_ref==candidate,'family_semantic_fixture_parser_release')
        catalog_refs={}
        for owner in OWNERS:
            w=registry.session(scope,uid(),roles=('researcher',),domain=owner)
            pub=registry.session(scope,uid(),roles=('publisher',),domain=owner)
            catalog_refs[owner]=[]
            for name in CATALOGS[owner]:
                doc=catalog[name];kind='capability' if name=='capabilities' else 'dictionary'
                identity='approved.'+name
                e=w.record_evidence(uid(),kind='controls',content={'purpose':'approved_semantic_schema','policy_digest':content_digest(p),'catalog_digest':content_digest(doc)},operation_id=uid())
                approved_catalog[(owner,identity)]=(doc,e,kind)
                c=w.stage(kind=kind,id=identity,version=doc.get('version','1.0.0'),title='Owner approved '+name,description='Synthetic scratch contract only.',tags=[],content=doc,evidence=[e],operation_id=uid())
                release=pub.publish(c,expected_head=None,operation_id=uid());need(release==c,'family_semantic_fixture_catalog')
                catalog_refs[owner].append(release)
        results={};upstream=p_ref
        for owner in OWNERS:
            live()
            def envelope(row):
                parsed_row=parser_envelope(row,p_ref)
                if owner=='normalization':return parsed_row
                norm=results['normalization']['rule'];got=normalize(_View(parser,norm),parsed_row['stage'])
                need(got['outcome']=='normalized','family_semantic_fixture_norm_unconfirmed')
                actual={'outcome':got['outcome'],'diagnostics':got['diagnostics'],'fields':_normalized_view(got,norm,parser)}
                need(actual==row['normalization'],'family_semantic_fixture_norm_changed')
                return {**parsed_row,'upstream_ref':upstream,'stage':got}
            def controls(lane):
                return [{'id':lane+'.'+str(i),'category':row['category'],'upstream':envelope(row),'expected':row['expected']} for i,row in enumerate(material['lanes'][owner][lane])]
            training=[envelope(row) for row in material['lanes'][owner]['training']]
            validation=controls('validation');blind=controls('blind')
            w=registry.session(scope,uid(),roles=('researcher',),domain=owner);pub=registry.session(scope,uid(),roles=('publisher',),domain=owner)
            result=_drive_owner(root/owner,w,pub,owner,'family.'+family+'.'+('norm' if owner=='normalization' else 'tax'),upstream,
                catalog_refs[owner],training,validation,blind,lambda view:decide(owner,view),budgets[owner],trusted_downstream,deadline,live,publish=owner=='normalization')
            results[owner]=result
            if result['state']=='blocked':
                return {'format':FORMAT,'state':'blocked','owners':{o:x['proof'] for o,x in results.items()},'external_model_calls':0,'production_publication':False,'activation':False}
            upstream=result['release']
        # Actual full F07 compile/gate, merged with unchanged previous native
        # rules and exact former independent suite. Expected additions come
        # only from the independently frozen owner semantics.
        live();rules=deepcopy(material['baseline_rules'])
        rules['parsers'].append(parser);rules['normalizers'].append(results['normalization']['rule']);rules['taxonomies'].append(results['taxonomy']['rule'])
        suite=deepcopy(material['baseline_examples']);seen=set()
        for owner in OWNERS:
            for lane in ('validation','blind'):
                for row in material['lanes'][owner][lane]:
                    s=row['sample'];digest=s['input_digest']
                    if digest in seen:continue
                    seen.add(digest);exp=expected_full(row['normalization'],row['taxonomy'])
                    category=s['category'] if exp['outcome']=='complete' else 'negative'
                    suite.append({'id':'semantic.'+str(len(suite)),'category':category,'raw':row['raw'],'scope':scope,'source':stand.source,'observation_id':s['observation_id'],'expected':exp})
        bundle=compile_bundle(RuleSet.from_dict(rules),suite,previous_bundle_id=material['pin']['bundle_id'])
        report=native.gate(bundle,suite);need(report['passed'] is True and all(x['passed'] for x in report['checks']) and len(report['checks'])==len(suite),'family_semantic_fixture_native_gate')
        live()
        if candidate_sink is not None:
            candidate_sink(deepcopy({'format':'ares.local.stand.family-candidate/1.0.0','scope':scope,'source':stand.source,'operator_id':stand.operator_id,
                'family':family,'semantic_manifest_digest':manifest_digest,'previous_pin':material['pin'],'parser_candidate_digest':content_digest(parser),
                'catalog_digest':content_digest(p['catalog']),'normalization_rule':results['normalization']['rule'],
                'normalization_digest':content_digest(results['normalization']['rule']),'taxonomy_rule':results['taxonomy']['rule'],
                'taxonomy_digest':content_digest(results['taxonomy']['rule']),'native_gate':{'bundle_id':bundle['manifest']['bundle_id'],
                    'examples_digest':bundle['manifest']['examples_digest'],'report_digest':content_digest(report)}}))
            live()
        return {'format':FORMAT,'state':'verified_scratch_only','owners':{o:x['proof'] for o,x in results.items()},
                'native_gate':{'passed':True,'rows':len(suite),'new_rows':len(seen),'bundle_id':bundle['manifest']['bundle_id'],'examples_digest':bundle['manifest']['examples_digest'],'report_digest':content_digest(report)},
                'sandbox_dependencies':{'parser':p_ref,'normalization':results['normalization']['release']},'taxonomy_published':False,
                'external_model_calls':0,'production_publication':False,'activation':False,'replay':False}
    finally:registry.close()
