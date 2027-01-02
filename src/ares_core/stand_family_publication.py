"""Owner-approved synthetic family handoff to real K01/F07, bounded replay.
Scratch candidates are untrusted proposals. Re-materialize independent live
owner evidence, re-run merged native gate, publish real immutable K01 releases,
then separate exact CAS and separately approved bounded replay. Never model.
"""
from copy import deepcopy
import argparse
from pathlib import Path
from uuid import UUID
from .contracts import content_digest,load_json,digest_bytes
from .compiler import compile_bundle,compile_parser_preview
from .domains import RuleSet,normalize
from .domains.rules import ref
from .downstream_checks import _normalized_view
from .parser_controls import MAX_CONTROLS
from .f07_pilot import RustRuntime
from .fixture_ingress import read_fixture_manifest
from .stand_family_evidence import _decode,_lane
from .stand_family_semantic import FamilySemanticEvidence,OWNERS,CATALOGS,expected_normalization,expected_taxonomy,expected_full
from .stand_family_semantic_fixture import _View
from .stand_learning import need,js,now,is_digest,LearningError
from .stand_research import StandResearch,_document,_read_private
from .runtime_stand import RuntimeStand
from .stand_learning_execution import wire

FORMAT='ares.local.stand.family-publication/1.0.0'
POLICY='ares.local.stand.family-publication.policy/1.0.0'
ARTIFACT='ares.local.stand.family-candidate/1.0.0'
DOMAINS=('parser','normalization','taxonomy')
FIELDS=set('format scope source operator_id artifact expires_at_epoch max_replays'.split())
AS=set('format scope source operator_id family semantic_manifest_digest previous_pin parser_candidate_digest catalog_digest normalization_rule normalization_digest taxonomy_rule taxonomy_digest native_gate'.split())
STATES=('approved','publishing','assembled','activating','activated','replaying','completed','needs_reconcile','revoked')

def _kid(v):return 'family.'+content_digest(v)
def _op(v):return str(UUID(hex=content_digest(v)[:32],version=4))
def _projection(a):
    e=a.get('event')
    return {'outcome':a['outcome'],'diagnostics':a['diagnostics'],**({'core':e['core'],'modules':e['modules']} if e is not None else {})}

class FamilyPublication:
    def __init__(self,stand):
        self.stand=stand;self.evidence=FamilySemanticEvidence(stand);self.families=self.evidence.families
        self.session=stand.session;self.identity=self.families.identity;self.key=self.families.key
        self.session.authorize('family.publication.journal')
        with self.session.atomic() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS stand_family_publication(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,family TEXT NOT NULL,policy TEXT NOT NULL,policy_digest TEXT NOT NULL,file_sha TEXT NOT NULL,receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,family))""")
    def _row(self,db,family):
        r=db.execute('SELECT * FROM stand_family_publication WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
        if r is None:return None
        p=load_json(r['policy']);v=load_json(r['receipt'])
        need(content_digest(p)==r['policy_digest'] and content_digest(v)==r['receipt_digest'] and v['policy_digest']==r['policy_digest'] and v['state'] in STATES and p['artifact']['family']==family and all(p[k]==x for k,x in self.identity.items()),'family_publication_integrity')
        return p,v,r['file_sha']
    def _save(self,p,v,**kw):
        new={**v,**kw}
        with self.session.atomic() as db:
            n=db.execute('UPDATE stand_family_publication SET receipt=?,receipt_digest=? WHERE scope=? AND source=? AND operator_id=? AND family=? AND receipt_digest=?',(js(new),content_digest(new),*self.key,p['artifact']['family'],content_digest(v))).rowcount
            need(n==1,'family_publication_conflict')
        return new
    def _live(self,p):
        a=p['artifact']
        with self.session.atomic() as db:
            cfg=self.families._config(db);sem=self.evidence._row(db,a['family'])
        need(cfg and not cfg[4] and sem is not None and sem[2]==a['semantic_manifest_digest'] and now()<min(p['expires_at_epoch'],cfg[0]['expires_at_epoch'],sem[0]['expires_at_epoch']),'family_publication_inactive')
        need(sem[1]['pin']==a['previous_pin'] and sem[0]['parser_candidate_digest']==a['parser_candidate_digest'] and content_digest(sem[0]['catalog'])==a['catalog_digest'],'family_publication_semantics')
        return cfg,sem
    def _preflight(self,p):
        a=p['artifact'];self._live(p);s=self.stand
        m=self.evidence.materialize(a['family'],a['semantic_manifest_digest'],authorize=True)
        # Real K01 stores one combined frozen proof per owner. The scratch
        # validation/blind checks must fit the actual existing K03/K04 bounds
        # before any immutable source publication can happen.
        need(len(m['parser_material']['controls'])+len(m['parser_material']['blind_controls'])<=MAX_CONTROLS
             and all(len(m['lanes'][o]['validation'])+len(m['lanes'][o]['blind'])<=128 for o in OWNERS),'family_publication_control_capacity')
        parser=m['parser_rule'];norm=a['normalization_rule'];tax=a['taxonomy_rule']
        need(s.active_pin()==m['pin']==a['previous_pin'] and content_digest(parser)==a['parser_candidate_digest'] and content_digest(m['policy']['catalog'])==a['catalog_digest'] and content_digest(norm)==a['normalization_digest'] and content_digest(tax)==a['taxonomy_digest'],'family_publication_artifact')
        rules=deepcopy(m['baseline_rules']);new={'parser':parser,'normalization':norm,'taxonomy':tax}
        for n,g in zip(DOMAINS,('parsers','normalizers','taxonomies')):
            need(all(r['id']!=new[n]['id'] for r in rules[g]),'family_publication_new_rule_only')
            rules[g].append(new[n])
        need(norm['parser']==ref(parser) and tax['normalization']==ref(norm) and norm['id']=='family.'+a['family']+'.norm' and tax['id']=='family.'+a['family']+'.tax','family_publication_chain')
        suite=deepcopy(m['baseline_examples']);seen=set()
        for owner in OWNERS:
            for lane in ('validation','blind'):
                for row in m['lanes'][owner][lane]:
                    sample=row['sample'];d=sample['input_digest']
                    if d in seen:continue
                    seen.add(d);exp=expected_full(row['normalization'],row['taxonomy']);category=sample['category'] if exp['outcome']=='complete' else 'negative'
                    suite.append({'id':'semantic.'+str(len(suite)),'category':category,'raw':row['raw'],'scope':s.scope,'source':s.source,'observation_id':sample['observation_id'],'expected':exp})
        need(len(suite)<=256,'family_publication_control_capacity')
        merged=RuleSet.from_dict(rules);bundle=compile_bundle(merged,suite,previous_bundle_id=m['pin']['bundle_id'])
        native=RustRuntime(s.runtime.binary,isolated_environment=True);report=native.gate(bundle,suite)
        actual={'bundle_id':bundle['manifest']['bundle_id'],'examples_digest':bundle['manifest']['examples_digest'],'report_digest':content_digest(report)}
        need(report['passed'] is True and len(report['checks'])==len(suite) and all(x['passed'] for x in report['checks']) and actual==a['native_gate'],'family_publication_native_gate')
        self._live(p)
        return m,new,suite,merged.to_dict()
    def approve(self,body,sha,*,authorize):
        need(authorize is True,'family_publication_approval');self.session.authorize('family.publication.approve')
        p=_document(body,sha);need(type(p) is dict and set(p)==FIELDS and p['format']==POLICY and all(p[k]==x for k,x in self.identity.items()),'family_publication_policy')
        a=p['artifact'];need(type(a) is dict and set(a)==AS and a['format']==ARTIFACT and all(a[k]==x for k,x in self.identity.items()) and all(is_digest(a[k]) for k in ('family','semantic_manifest_digest','parser_candidate_digest','catalog_digest','normalization_digest','taxonomy_digest')),'family_publication_artifact')
        need(type(a['native_gate']) is dict and set(a['native_gate'])=={'bundle_id','examples_digest','report_digest'} and all(is_digest(x) for x in a['native_gate'].values()),'family_publication_artifact')
        need(type(p['expires_at_epoch']) is int and type(p['max_replays']) is int and p['max_replays']>=0,'family_publication_policy')
        family=a['family'];digest=content_digest(p)
        with self.session.atomic() as db:old=self._row(db,family)
        if old:
            need(old[0]==p and old[2]==sha,'family_publication_conflict');return self.status(family)
        cfg,sem=self._live(p);need(p['expires_at_epoch']<=min(cfg[0]['expires_at_epoch'],sem[0]['expires_at_epoch']) and p['max_replays']<=cfg[0]['max_samples_per_family'],'family_publication_budget')
        self._preflight(p)
        prior=self.stand.reconciler.assembly(self.stand.source,a['previous_pin']['bundle_id'])
        if prior is None:
            need(self.stand._native_pin(a['previous_pin']['bundle_id'])==a['previous_pin'],'family_publication_prior')
        else:need(prior['pin']==a['previous_pin'],'family_publication_prior')
        v={'policy_digest':digest,'state':'approved','prior_assembly':prior,'releases':{},'assembly':None,'activation_op':None,'replays':[],'reason':None}
        with self.session.atomic() as db:db.execute('INSERT INTO stand_family_publication VALUES(?,?,?,?,?,?,?,?,?)',(*self.key,family,js(p),digest,sha,js(v),content_digest(v)))
        return self.status(family)
    def _prior(self,p,v,svc):
        a=p['artifact'];s=self.stand
        need(s.reconciler.assembly(s.source,a['previous_pin']['bundle_id'])==v['prior_assembly'],'family_publication_prior')
        if v['prior_assembly'] is None:
            need(s._native_pin(a['previous_pin']['bundle_id'])==a['previous_pin'],'family_publication_prior');return []
        prior=v['prior_assembly']
        for r in prior['closure']:need(svc.reader.head(r['kind'],r['id'],domain=r['domain'])==r,'family_publication_prior_stale')
        return prior['rule_refs']
    def _release(self,svc,owner,rule,controls,deps):
        writer=svc._actor(owner,'researcher');pub=svc._actor(owner,'publisher')
        d=content_digest(controls);e=writer.record_evidence(_kid({'controls':d}),kind='controls',content=controls,operation_id=_kid({'freeze':d}));svc._trust(e,'owner_controls')
        seed={'owner':owner,'rule':content_digest(rule),'controls':e,'dependencies':deps}
        r=writer.stage(kind='rule',id=rule['id'],version=rule['version'],title=rule['id'],description='Explicit synthetic family candidate, independently rechecked on source stand',tags=[self.stand.source],content=rule,dependencies=deps,evidence=[e],operation_id=_kid({'stage':seed}))
        head=writer.head('rule',rule['id']);need(head in (None,r),'family_publication_head_conflict')
        pub.publish(r,expected_head=None,operation_id=_kid({'publish':r}));need(writer.head('rule',rule['id'])==r and svc.reader.read(r)['content']==rule,'family_publication_release')
        return r
    def _catalog(self,p,m,svc,owner):
        family=p['artifact']['family'];catalog=m['policy']['catalog'];assets=[]
        for name in CATALOGS[owner]:
            body=catalog[name]
            assets.append({'kind':'capability' if name=='capabilities' else 'dictionary','id':'family.'+family+'.'+name,'version':body.get('version','1.0.0'),'title':'Approved synthetic family '+name,'description':'Independent owner schema for family evidence','tags':[self.stand.source],'content':body})
        return svc.publish_catalog(*wire({**self.identity,'owner':owner,'catalog':assets}))['published']
    def _controls(self,m,new,owner,up,catalog_refs):
        s=self.stand;parser=new['parser'];norm=new['normalization'];target=ref(parser)
        native=RustRuntime(s.runtime.binary,isolated_environment=True);artifact=compile_parser_preview([*m['peers'],parser]);parsed={}
        def envelope(row):
            sample=row['sample'];d=sample['input_digest']
            if d not in parsed:
                actual=native._call('parse-preview',artifact,[{'raw':row['raw'],'source':s.source,'scope':s.scope,'observation_id':sample['observation_id']}])
                need(type(actual) is list and len(actual)==1,'family_publication_parser')
                x=actual[0];need(x['outcome']=='unique_match' and x['parser']==target and x['matched_parsers']==[target] and x['captures']==row['parser_expected']['captures'],'family_publication_parser')
                parsed[d]=x
            got=deepcopy(parsed[d])
            if owner=='taxonomy':
                got=normalize(_View(parser,norm),got)
                need(got['outcome']=='normalized' and {'outcome':got['outcome'],'diagnostics':got['diagnostics'],'fields':_normalized_view(got,norm,parser)}==row['normalization'],'family_publication_normalization')
            return {'scope':s.scope,'upstream_ref':up,'observation_id':sample['observation_id'],'stage':got}
        training=[envelope(r) for r in m['lanes'][owner]['training']]
        frozen=[{'id':lane+'.'+str(i),'category':r['category'],'upstream':envelope(r),'expected':r['expected']} for lane in ('validation','blind') for i,r in enumerate(m['lanes'][owner][lane])]
        return {'format':'ares.downstream.controls/1.0.0','scope':s.scope,'owner':owner,'target':{'id':new[owner]['id'],'version':new[owner]['version']},'upstream_ref':up,'catalog_refs':catalog_refs,'training':training,'frozen':frozen}
    def _bind_parser(self,p,svc,r):
        family=p['artifact']['family'];bridge=self.evidence.parser
        with self.session.atomic() as db:pr=bridge._row(db,family)
        need(pr is not None and pr[1]['state']=='staged' and pr[1]['candidate_digest']==p['artifact']['parser_candidate_digest'],'family_publication_parser_proof')
        bind,data,peers,contract=bridge._frozen(family,pr[0]['manifest_digest'])
        with bridge._domain(bind,data,peers,contract) as domain:
            self.stand.reconciler.bind_publication(pr[1]['task_id'],svc._actor('parser','researcher'),r,read_validated_rule=domain.rule_for_candidate)
    def _check_releases(self,v,svc,new=None):
        for owner,r in v['releases'].items():
            need(owner in DOMAINS and svc.reader.head(r['kind'],r['id'],domain=owner)==r,'family_publication_release_stale')
            if new is not None:need(svc.reader.read(r)['content']==new[owner],'family_publication_release_mismatch')
    def _check_assembly(self,p,v,svc):
        s=self.stand;a=p['artifact'];assembly=v['assembly'];need(assembly is not None,'family_publication_assembly')
        prior=self._prior(p,v,svc);self._check_releases(v,svc)
        refs=[*prior,*[v['releases'][n] for n in DOMAINS]]
        need(s.reconciler.assembly(s.source,assembly['pin']['bundle_id'])==assembly and assembly['previous_pin']==a['previous_pin'] and assembly['pin']['bundle_id']==a['native_gate']['bundle_id'] and sorted(map(js,assembly['rule_refs']))==sorted(map(js,refs)),'family_publication_assembly')
        if v['prior_assembly']:
            need(set(map(js,v['prior_assembly']['closure']))<=set(map(js,assembly['closure'])),'family_publication_prior_closure')
        for r in assembly['closure']:need(svc.reader.head(r['kind'],r['id'],domain=r['domain'])==r,'family_publication_release_stale')
        return assembly
    def publish(self,family,*,authorize):
        need(authorize is True and is_digest(family),'family_publication_approval');self.session.authorize('family.publication.run')
        with self.session.atomic() as db:r=self._row(db,family)
        need(r is not None,'family_publication_missing');p,v,_=r
        if v['state'] not in ('approved','publishing'):return self.status(family)
        try:
            m,new,suite,merged=self._preflight(p)
            with StandResearch(self.stand) as svc:
                prior=self._prior(p,v,svc);self._check_releases(v,svc,new)
                for owner in DOMAINS:
                    if owner in v['releases']:continue
                    if owner=='parser':
                        controls={'target':new[owner]['id'],'cases':m['parser_material']['controls']+m['parser_material']['blind_controls']}
                        r=self._release(svc,owner,new[owner],controls,[]);self._bind_parser(p,svc,r)
                    else:
                        upstream=v['releases']['parser' if owner=='normalization' else 'normalization']
                        cat=self._catalog(p,m,svc,owner);controls=self._controls(m,new,owner,upstream,cat)
                        r=self._release(svc,owner,new[owner],controls,[upstream,*cat])
                    v=self._save(p,v,state='publishing',releases={**v['releases'],owner:r})
                    return self.status(family)
                # Actual independent Rust F07 gate via real K06 assembly and
                # current real K01 release closure, not the scratch proof.
                refs=[*prior,*[v['releases'][n] for n in DOMAINS]]
                assembly=self.stand.admit_knowledge(svc.reader,refs,suite,previous_pin=p['artifact']['previous_pin'])
                a=p['artifact'];pin=assembly['pin'];proof=self.stand.bundles.evidence(pin)
                need(pin['bundle_id']==a['native_gate']['bundle_id'] and content_digest(proof['gate'])==a['native_gate']['report_digest'] and self.stand.bundles.rules(pin)==merged and self.stand.active_pin()==a['previous_pin'],'family_publication_assembly')
                self._check_assembly(p,{**v,'assembly':assembly},svc)
                v=self._save(p,v,state='assembled',assembly=assembly)
        except Exception:
            self._save(p,v,state='needs_reconcile',reason='family_publication_unconfirmed')
        return self.status(family)
    def _freeze_replays(self,p,m):
        a=p['artifact'];family=a['family'];cfg,_=self._live(p);fp,fd=cfg[:2]
        with self.session.atomic() as db:
            parser=self.evidence.parser._row(db,family);representative=parser[0]['representative'];tid=parser[1]['task_id']
            generation=db.execute('SELECT * FROM stand_family_generation WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
            frozen=self.families._manifest(generation,fp,fd,family,a['previous_pin'])
            rows=db.execute('SELECT * FROM stand_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=? AND sequence<=? ORDER BY CASE WHEN observation_id=? THEN 0 ELSE 1 END,sequence,input_digest LIMIT ?',(*self.key,family,frozen['freeze_cursor'],representative['observation_id'],fp['max_samples_per_family'])).fetchall()
        selected=[]
        for r in rows:
            if len(selected)>=p['max_replays']:break
            sample=self.families._ref(r);oid=sample['observation_id']
            got,_=self.families._sample_raw(oid,sample['attempt'],sample['input_digest'],sample['feedback_digest'],a['previous_pin'])
            if got is None:continue
            raw,expires=got;decoded=_decode(raw,fp)
            need(decoded is not None and expires==sample['expires'] and decoded[1]==sample['category'] and _lane(fp,sample['input_digest'])==sample['lane'] and self.families._family(fp,fd,a['previous_pin'],decoded[0])==family,'family_publication_replay_family')
            norm=expected_normalization(decoded[2]['captures'],m['policy']['catalog']);tax=expected_taxonomy(norm,m['policy']['catalog']);expected=expected_full(norm,tax)
            if expected['outcome']!='complete':continue
            f=self.stand.feedback(oid,sample['attempt']);rep=sample==representative
            if f['resolution'] is not None or (rep and (f['task_ref'] or {}).get('id')!=tid) or (not rep and f['task_ref'] is not None):continue
            selected.append({'sample':sample,'expected_digest':content_digest(expected),'bound_parser_task_id':tid if rep else None,'operation_id':_op({'family':family,'policy':content_digest(p),'observation':oid,'attempt':sample['attempt']}),'state':'pending','reason':None,'feedback_resolved':False})
        return selected
    def _activation_receipt(self,p,v):
        s=self.stand;a=p['artifact'];r=s.bundles.activation_receipt(s.scope,s.source,v['activation_op'])
        if r is not None:need(r=={'kind':'activate','expected_bundle_id':a['previous_pin']['bundle_id'],'pin':v['assembly']['pin']},'family_publication_activation_conflict')
        return r
    def activate(self,family,*,authorize):
        need(authorize is True and is_digest(family),'family_activation_approval');self.session.authorize('family.activation')
        with self.session.atomic() as db:r=self._row(db,family)
        need(r is not None,'family_publication_missing');p,v,_=r
        if v['state'] not in ('assembled','activating'):return self.status(family)
        a=p['artifact'];s=self.stand
        try:
            self._live(p)
            with StandResearch(s) as svc:
                assembly=self._check_assembly(p,v,svc)
                if v['state']=='assembled':
                    m,_,_,_=self._preflight(p);need(s.active_pin()==a['previous_pin'],'family_activation_stale')
                    v=self._save(p,v,state='activating',activation_op=_op({'purpose':'family.activation','policy':content_digest(p),'pin':assembly['pin']}),replays=self._freeze_replays(p,m))
                receipt=self._activation_receipt(p,v)
                if receipt is None:
                    self._preflight(p);need(s.active_pin()==a['previous_pin'],'family_activation_stale')
                    s.activate_knowledge(svc.reader,assembly['pin'],expected_bundle_id=a['previous_pin']['bundle_id'],operation_id=v['activation_op']);receipt=self._activation_receipt(p,v)
                need(receipt is not None and s.active_pin()==assembly['pin'],'family_activation_unconfirmed')
                v=self._save(p,v,state='activated')
        except Exception:self._save(p,v,state='needs_reconcile',reason='family_activation_unconfirmed')
        return self.status(family)
    def _read_replay(self,p,x):
        # Original exact family proof, but active pointer now new. Never
        # re-materialize all frozen evidence (it requires the old active pin).
        s=self.stand;a=p['artifact'];sample=x['sample'];oid=sample['observation_id'];attempt=sample['attempt'];cfg,sem=self._live(p);fp,fd=cfg[:2]
        f=s.feedback(oid,attempt);need(content_digest(f['feedback_ref'])==sample['feedback_digest'] and f['owner_domain']=='parser' and f['outcome']=='unknown_format','family_replay_feedback')
        origin=s.flow.ingress_origin(s.scope,oid);need(origin['input_digest']==sample['input_digest'] and origin['source']==s.source and origin['runtime_stream_id']==self.families.stream,'family_replay_binding')
        manifest=read_fixture_manifest(s.root/'fixture-uploads.db',scope=s.scope,source=s.source,upload_id=origin['upload_id'],operator_id=s.operator_id,runtime_stream_id=self.families.stream)
        need(manifest['classification']=='synthetic_fixture' and 0<=origin['position']<manifest['row_count'],'family_replay_origin')
        raw=s.read_failed_input(oid,attempt,authorize_material=lambda i:content_digest(i['feedback_ref'])==sample['feedback_digest'])
        decoded=_decode(raw,fp);need(digest_bytes(raw.encode('utf-8','strict'))==sample['input_digest'] and decoded is not None and self.families._family(fp,fd,a['previous_pin'],decoded[0])==a['family'] and decoded[1]==sample['category'] and _lane(fp,sample['input_digest'])==sample['lane'],'family_replay_binding')
        norm=expected_normalization(decoded[2]['captures'],sem[0]['catalog']);tax=expected_taxonomy(norm,sem[0]['catalog']);need(content_digest(expected_full(norm,tax))==x['expected_digest'],'family_replay_semantics')
        return f
    def _replay_one(self,p,v,x,native):
        s=self.stand;a=p['artifact'];target=v['assembly']['pin'];sample=x['sample'];oid=sample['observation_id'];attempt=sample['attempt'];op=x['operation_id']
        obs=s.observation(oid);need(obs['expires']==sample['expires'],'family_replay_expiry_binding')
        history=s.flow.history(s.scope,oid);old=[r for r in history if r['operation_id']==op]
        need(any(h['attempt']==attempt and h['pin']==a['previous_pin'] and h['outcome']=='unknown_format' for h in history),'family_replay_original')
        f=s.feedback(oid,attempt);need(content_digest(f['feedback_ref'])==sample['feedback_digest'],'family_replay_feedback')
        rep=x['bound_parser_task_id'] is not None
        if rep:need((f['task_ref'] or {}).get('id')==x['bound_parser_task_id'],'family_replay_task')
        else:need(f['task_ref'] is None and f['resolution'] is None,'family_replay_task')
        if old:
            need(len(old)==1 and old[0]['attempt']==attempt+1==obs['attempt'] and old[0]['pin']==target,'family_replay_conflict')
            if old[0]['outcome']=='received':
                if obs['availability']!='retained':return {**x,'state':'expired','reason':'retained_input_unavailable'}
                self._read_replay(p,x)
        else:
            need(obs['attempt']==attempt and obs['pin']==a['previous_pin'] and f['resolution'] is None,'family_replay_conflict')
            if obs['availability']!='retained':return {**x,'state':'expired','reason':'retained_input_unavailable'}
            self._read_replay(p,x)
        def valid(h):
            return h['outcome']=='complete' and h['event'] is not None and content_digest(_projection(h))==x['expected_digest'] and all(h['event'][n]==native[n] for n in DOMAINS)
        if rep:out=s.replay(oid,attempt,pin=target,operation_id=op,validate_complete=valid)
        else:out=s.flow.replay(s.scope,oid,op,expected_pin=target)
        exact=[h for h in s.flow.history(s.scope,oid) if h['operation_id']==op]
        need(len(exact)==1 and exact[0]['attempt']==out['attempt']==attempt+1 and exact[0]['pin']==target and valid(exact[0]),'family_replay_unconfirmed')
        f=s.feedback(oid,attempt)
        expected={'operation_id':op,'attempt':attempt+1,'pin':target}
        need(f['resolution']==expected if rep else f['resolution'] is None,'family_replay_resolution')
        return {**x,'state':'complete_K06_bound' if rep else 'complete_without_K06_binding','feedback_resolved':rep,'reason':None}
    def replay(self,family,*,limit,authorize):
        need(authorize is True and is_digest(family) and type(limit) is int and 1<=limit<=128,'family_replay_approval');self.session.authorize('family.replay')
        with self.session.atomic() as db:r=self._row(db,family)
        need(r is not None,'family_publication_missing');p,v,_=r
        if v['state'] not in ('activated','replaying'):return self.status(family)
        try:
            self._live(p);s=self.stand
            with StandResearch(s) as svc:
                assembly=self._check_assembly(p,v,svc);need(self._activation_receipt(p,v) is not None and s.active_pin()==assembly['pin'],'family_replay_active_pin')
                native={n:ref(svc.reader.read(v['releases'][n])['content']) for n in DOMAINS}
                done=0
                for i,x in enumerate(v['replays']):
                    if done>=limit:break
                    if x['state'] not in ('pending','intent'):continue
                    self._live(p);need(s.active_pin()==assembly['pin'],'family_replay_active_pin')
                    rows=deepcopy(v['replays']);rows[i]={**x,'state':'intent'};v=self._save(p,v,state='replaying',replays=rows)
                    result=self._replay_one(p,v,rows[i],native);rows=deepcopy(v['replays']);rows[i]=result
                    v=self._save(p,v,state='replaying',replays=rows);done+=1
                if not any(x['state'] in ('pending','intent') for x in v['replays']):v=self._save(p,v,state='completed')
        except Exception:self._save(p,v,state='needs_reconcile',reason='family_replay_unconfirmed')
        return self.status(family)
    def revoke(self,family,*,authorize):
        need(authorize is True and is_digest(family),'family_publication_approval')
        self.session.authorize('family.publication.revoke')
        with self.session.atomic() as db:r=self._row(db,family)
        need(r is not None,'family_publication_missing');self._save(r[0],r[1],state='revoked',reason='operator_revoked_pointer_not_changed');return self.status(family)
    def status(self,family):
        need(is_digest(family),'family_publication_identity')
        with self.session.atomic() as db:r=self._row(db,family)
        return {'format':FORMAT,**self.identity,'family':family,'receipt':r[1] if r else None,'active_pin':self.stand.active_pin(),'external_model_calls':0,'network_mode':'disabled','automatic_activation':False,'automatic_replay':False}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);parser.add_argument('--root',type=Path,required=True);parser.add_argument('--runtime',type=Path)
    sub=parser.add_subparsers(dest='command',required=True)
    a=sub.add_parser('approve');a.add_argument('--policy',type=Path,required=True);a.add_argument('--sha256',required=True);a.add_argument('--approve-synthetic-publication',action='store_true')
    for n,opt in (('publish','--approve-publication-step'),('activate','--approve-activation'),('replay','--approve-family-replay'),('revoke','--approve')):
        a=sub.add_parser(n);a.add_argument('--family',required=True);a.add_argument(opt,action='store_true',dest='authorize')
        if n=='replay':a.add_argument('--limit',type=int,required=True)
    a=sub.add_parser('status');a.add_argument('--family',required=True)
    a=parser.parse_args(argv)
    try:
        with RuntimeStand.open(a.root,runtime_binary=a.runtime) as s:
            svc=FamilyPublication(s)
            if a.command=='approve':result=svc.approve(_read_private(a.policy),a.sha256,authorize=a.approve_synthetic_publication)
            elif a.command=='status':result=svc.status(a.family)
            elif a.command=='replay':result=svc.replay(a.family,limit=a.limit,authorize=a.authorize)
            else:result=getattr(svc,a.command)(a.family,authorize=a.authorize)
        print(js(result),flush=True);return 0
    except LearningError as e:print(js({'error':str(e)}),flush=True);return 1
    except Exception:print(js({'error':'family_publication_failed_closed'}),flush=True);return 1
if __name__=='__main__':raise SystemExit(main())
