"""Owner-authorized semantic evidence from a proved synthetic family.

The expectations come from the independent JSON oracle and explicit owner
semantics, never from a learned parser/normalizer/taxonomy output. The
journal stores only approved schema and selected reference/digests.
"""
from __future__ import annotations

from datetime import datetime,timezone
import re
from copy import deepcopy
from .contracts import content_digest,load_json,MAX_INT
from .domains.rules import MAX_FIELDS
from .downstream_checks import check_catalog
from .parser_controls import MAX_CONTROLS
from .stand_family_evidence import QUOTAS,_decode,_lane
from .stand_family_parser import FamilyParserBridge
from .stand_learning import need,js,now,is_digest,LearningError
from .stand_research import _document

FORMAT='ares.local.stand.family-semantic/1.0.0'
POLICY='ares.local.stand.family-semantic.policy/1.0.0'
MANIFEST='ares.local.stand.family-semantic.manifest/1.0.0'
OWNERS=('normalization','taxonomy')
CATALOGS={'normalization':('capabilities','enum'),'taxonomy':('class','module')}
FIELDS=set('format scope source operator_id family manifest_digest parser_candidate_digest expires_at_epoch catalog unused_captures quotas'.split())
OPERATIONS={'nonempty-string':'string','enum':'string','utc-timestamp':'timestamp','uint-bytes':'integer'}
UINT=re.compile(r'(?:0|[1-9][0-9]*)\Z')
STAMP=re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-][0-9]{2}:[0-9]{2})\Z')


def _shape(policy,identity,family,manifest_digest,candidate_digest):
    need(type(policy) is dict and set(policy)==FIELDS and policy['format']==POLICY and all(policy[k]==v for k,v in identity.items())
         and policy['family']==family and policy['manifest_digest']==manifest_digest and policy['parser_candidate_digest']==candidate_digest,'family_semantic_policy_binding')
    need(type(policy['expires_at_epoch']) is int and 0<policy['expires_at_epoch']<=MAX_INT,'family_semantic_expiry')
    catalog=policy['catalog']
    need(type(catalog) is dict and set(catalog)==set(k for names in CATALOGS.values() for k in names) and all(type(v) is dict for v in catalog.values()),'family_semantic_catalog')
    for owner,names in CATALOGS.items():
        check_catalog(owner,[{'ref':{'domain':owner,'kind':'capability' if n=='capabilities' else 'dictionary',
                                     'version':catalog[n].get('version','1.0.0')},'content':catalog[n]} for n in names])
    fields=catalog['capabilities']['fields']
    need(all(f.get('operation') in OPERATIONS and OPERATIONS[f['operation']]==f['type'] and 'mapping' in f for f in fields),'family_semantic_operation')
    names={f['name']:f for f in fields};cls=catalog['class'];module=catalog['module']
    need(all(v in names and names[v]['type']==('timestamp' if k=='event_time' else 'string') and names[v]['unit'] is None for k,v in cls['roles'].items()),'family_semantic_roles')
    condition=names.get(cls['condition']['field'])
    need(condition is not None and condition['operation']=='enum' and cls['condition']['equals'] in condition['mapping'].values(),'family_semantic_class')
    need(all(f['type'] in ('integer','string') and f['field'] in names and names[f['field']]['type']==f['type'] and names[f['field']]['unit']==f['unit'] for f in module['fields']),'family_semantic_module')
    unused=policy['unused_captures']
    from .domains.rules import token
    need(type(unused) is list and len(unused)<=MAX_FIELDS and all(token(k) for k in unused) and len(set(unused))==len(unused),'family_semantic_unused')
    q=policy['quotas'];need(type(q) is dict and set(q)==set(QUOTAS) and all(type(v) is int and v>0 for v in q.values()),'family_semantic_quotas')
    need(q['training']<=16 and all(sum(q[k] for k in QUOTAS if k.startswith(lane))<=MAX_CONTROLS for lane in ('validation','blind')),'family_semantic_quotas')
    return policy


def _transform(value,field):
    # Independent narrow oracle for the explicitly approved legacy operations;
    # neither F05's transform nor any candidate rule is called here.
    if value is None:return None,'null'
    if value=='':return None,'empty'
    if type(value) is not str:return None,'type'
    op=field['operation']
    if op=='nonempty-string':return value,None
    if op=='enum':
        return (field['mapping'][value],None) if value in field['mapping'] else (None,'unknown_enum')
    if op=='uint-bytes':
        if not UINT.fullmatch(value):return None,'range' if value.startswith('-') else 'invalid'
        if len(value)>len(str(MAX_INT)) or int(value)>MAX_INT:return None,'range'
        return int(value),None
    if op=='utc-timestamp':
        if not STAMP.fullmatch(value) or value.endswith('-00:00'):return None,'timestamp_context_or_format'
        if not value.endswith('Z') and (int(value[-5:-3])>=24 or int(value[-2:])>=60):return None,'invalid'
        try:
            d=datetime.fromisoformat(value).astimezone(timezone.utc)
            return d.isoformat(timespec='seconds').replace('+00:00','Z'),None
        except (ValueError,OverflowError):return None,'invalid'
    raise LearningError('learning.family_semantic_operation')


def expected_normalization(captures,catalog):
    values={};diagnostics=[];failed=False
    for f in catalog['capabilities']['fields']:
        c=captures[f['capture']]
        v,reason=(None,'missing') if c['state']=='missing' else _transform(c['value'],f)
        if reason:
            diagnostics.append('normalization.'+f['name']+'.'+reason);failed|=f['required']
        else:values[f['name']]={'value':v,'type':f['type'],'unit':f['unit'],'capture':f['capture'],'operation':f['operation']}
    return {'outcome':'normalization_error','diagnostics':diagnostics} if failed else {'outcome':'normalized','diagnostics':diagnostics,'fields':values}


def expected_taxonomy(normalized,catalog):
    if normalized['outcome']!='normalized':return None  # not a confirmed upstream input
    values=normalized['fields'];cls=catalog['class'];mod=catalog['module'];cond=cls['condition']
    if values.get(cond['field'],{}).get('value')!=cond['equals']:
        return {'outcome':'taxonomy_error','diagnostics':['taxonomy.no_class']}
    if any(k not in values for k in list(cls['roles'].values())+[f['field'] for f in mod['fields'] if f['required']]):
        return {'outcome':'taxonomy_error','diagnostics':['taxonomy.missing_capability']}
    core={'class':cls['id'],**{role:values[field]['value'] for role,field in cls['roles'].items()}}
    module={'id':mod['id'],'version':mod['version'],'fields':{f['name']:values[f['field']]['value'] for f in mod['fields'] if f['field'] in values}}
    sources={'core.'+role:values[field]['capture'] for role,field in cls['roles'].items()}
    sources['core.class']=values[cond['field']]['capture']
    sources.update({'module.'+f['name']:values[f['field']]['capture'] for f in mod['fields'] if f['field'] in values})
    return {'outcome':'classified','diagnostics':[],'class_version':cls['version'],'core':core,'module':module,'sources':sources}


def expected_full(normalized,classified):
    if normalized['outcome']!='normalized':return normalized
    if classified['outcome']!='classified':return {'outcome':'taxonomy_error','diagnostics':normalized['diagnostics']+classified['diagnostics']}
    return {'outcome':'complete','diagnostics':normalized['diagnostics'],'core':classified['core'],'modules':[classified['module']]}


class FamilySemanticEvidence:
    def __init__(self,stand):
        self.stand=stand;self.parser=FamilyParserBridge(stand);self.families=self.parser.families
        self.session=stand.session;self.key=self.families.key;self.identity=self.families.identity
        self.session.authorize('family.semantic.journal')
        with self.session.atomic() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS stand_family_semantic(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,family TEXT NOT NULL,policy TEXT NOT NULL,policy_digest TEXT NOT NULL,file_sha TEXT NOT NULL,manifest TEXT NOT NULL,manifest_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,family))""")

    def _parser_proof(self,family,manifest_digest):
        with self.session.atomic() as db:r=self.parser._row(db,family)
        need(r is not None and r[0]['manifest_digest']==manifest_digest,'family_semantic_parser_missing')
        p,v=r;need(v['state']=='staged' and v['proof']['passed'] is True and is_digest(v['candidate_digest']),'family_semantic_parser_unproved')
        task=self.session.get_task(v['task_id'])
        need(task['state']=='SUCCEEDED' and task['result_refs']==[v['candidate_ref']],'family_semantic_parser_task')
        bind,data,peers,contract=self.parser._frozen(family,manifest_digest)
        need({**bind,'budget':p['budget']}==p,'family_semantic_parser_binding')
        with self.parser._domain(bind,data,peers,contract) as domain:
            rule=domain.rule_for_candidate(v['task_id'],v['candidate_ref'])
        need(content_digest(rule)==v['candidate_digest'],'family_semantic_parser_binding')
        with self.session.atomic() as db:
            cfg=self.families._config(db)
            g=db.execute('SELECT * FROM stand_family_generation WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
            need(cfg is not None and not cfg[4] and now()<cfg[0]['expires_at_epoch'],'family_semantic_policy_inactive')
            family_policy,digest=cfg[:2]
            m=self.families._manifest(g,family_policy,digest,family,bind['pin'])
        return rule,peers,bind,data,family_policy,m

    def _row(self,db,family):
        r=db.execute('SELECT * FROM stand_family_semantic WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
        if r is None:return None
        p=load_json(r['policy']);m=load_json(r['manifest'])
        need(type(p) is dict and set(p)==FIELDS and type(m) is dict and set(m)==set('format scope source operator_id family parser_candidate_digest parser_manifest_digest policy_digest pin rows'.split())
             and content_digest(p)==r['policy_digest'] and content_digest(m)==r['manifest_digest'] and m['policy_digest']==r['policy_digest']
             and m['format']==MANIFEST and m['family']==family==p['family'] and m['parser_manifest_digest']==p['manifest_digest']
             and m['parser_candidate_digest']==p['parser_candidate_digest'] and all(m[k]==v and p[k]==v for k,v in self.identity.items()),'family_semantic_integrity')
        return p,m,r['manifest_digest'],r['file_sha']

    def _sample(self,r,family,bind,family_policy,policy,freeze_cursor):
        sample=self.families._ref(r)
        need(sample['family']==family and sample['sequence']<=freeze_cursor and _lane(family_policy,sample['input_digest'])==sample['lane'],'family_semantic_sample_binding')
        need(now()<policy['expires_at_epoch'],'family_semantic_policy_inactive')
        got,_=self.families._sample_raw(sample['observation_id'],sample['attempt'],sample['input_digest'],sample['feedback_digest'],bind['pin'])
        if got is None:return None
        raw,expires=got;decoded=_decode(raw,family_policy)
        need(decoded is not None and expires==sample['expires'],'family_semantic_sample_binding')
        value,category,expected=decoded
        need(category==sample['category'] and self.families._family(family_policy,bind['policy_digest'],bind['pin'],value)==family,'family_semantic_sample_binding')
        norm=expected_normalization(expected['captures'],policy['catalog']);tax=expected_taxonomy(norm,policy['catalog'])
        return {'sample':sample,'raw':raw,'parser_expected':expected,'normalization':norm,'taxonomy':tax}

    def _select(self,family,bind,fp,policy,freeze_cursor):
        chosen={owner:{role:[] for role in QUOTAS} for owner in OWNERS};seen={owner:set() for owner in OWNERS}
        # Only existing bounded family journal metadata. Separate lane/digest
        # provenance is stable across domains; cross-family parser negatives
        # are not downstream observations.
        with self.session.atomic() as db:
            count=db.execute('SELECT count(*) FROM stand_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()[0]
            need(count<=fp['max_samples_per_family'],'family_semantic_sample_capacity')
            rows=db.execute('SELECT * FROM stand_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=? AND sequence<=? ORDER BY sequence,input_digest LIMIT ?',(*self.key,family,freeze_cursor,fp['max_samples_per_family']))
            for r in rows:
                if all(len(chosen[o][k])==policy['quotas'][k] for o in OWNERS for k in QUOTAS):break
                data=self._sample(r,family,bind,fp,policy,freeze_cursor)
                if data is None:continue
                lane=data['sample']['lane']
                for owner in OWNERS:
                    expected=data[owner]
                    if expected is None:continue
                    success=expected['outcome']==('normalized' if owner=='normalization' else 'classified')
                    category=data['sample']['category'] if success else 'negative'
                    if lane=='training':
                        if not success:continue
                        role='training'
                    else:role=lane+'_'+category
                    stage=content_digest(data['parser_expected']['captures'] if owner=='normalization' else data['normalization'])
                    if stage in seen[owner] or len(chosen[owner][role])>=policy['quotas'][role]:continue
                    seen[owner].add(stage)
                    chosen[owner][role].append({'owner':owner,'role':role,'sample':data['sample'],'expected_digest':content_digest(expected),
                        'parser_expected_digest':content_digest(data['parser_expected']),'normalized_expected_digest':content_digest(data['normalization'])})
        missing=[o+'.'+role for o in OWNERS for role in QUOTAS if len(chosen[o][role])!=policy['quotas'][role]]
        return ([x for o in OWNERS for role in QUOTAS for x in chosen[o][role]],missing)

    def prepare_from_template(self,family,manifest_digest,template_body,template_sha256,*,authorize):
        """Apply explicit owner semantics only to enumerated observed family digests."""
        need(authorize is True and is_digest(family) and is_digest(manifest_digest),'family_semantic_approval')
        self.session.authorize('family.semantic.template')
        t=_document(template_body,template_sha256)
        fields=set('format scope source operator_id family_policy_digest families expires_at_epoch catalog unused_captures quotas'.split())
        need(type(t) is dict and set(t)==fields and t['format']=='ares.local.stand.family-semantic.template/1.0.0' and all(t[k]==v for k,v in self.identity.items()) and is_digest(t['family_policy_digest']),'family_semantic_template_binding')
        fs=t['families'];need(type(fs) is list and all(is_digest(x) for x in fs) and len(set(fs))==len(fs) and family in fs,'family_semantic_template_family')
        rule,_,bind,_,fp,_=self._parser_proof(family,manifest_digest)
        need(t['family_policy_digest']==content_digest(fp) and len(fs)<=fp['max_families'],'family_semantic_template_binding')
        p={'format':POLICY,**self.identity,'family':family,'manifest_digest':manifest_digest,'parser_candidate_digest':content_digest(rule),**{k:deepcopy(t[k]) for k in ('expires_at_epoch','catalog','unused_captures','quotas')}}
        _shape(p,self.identity,family,manifest_digest,content_digest(rule))
        need(now()<p['expires_at_epoch']<=fp['expires_at_epoch'],'family_semantic_policy_inactive')
        mapped={f['capture'] for f in p['catalog']['capabilities']['fields']};unused=set(p['unused_captures']);available={c['name'] for c in rule['captures']}
        if mapped&unused or mapped|unused!=available:
            return {'format':FORMAT,**self.identity,'family':family,'state':'awaiting_authoritative_mapping','reason':'capture_mapping_incomplete','model_calls':0}
        from .stand_learning_execution import wire
        with self.session.atomic() as db:
            db.execute('CREATE TABLE IF NOT EXISTS stand_family_semantic_template(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,family TEXT NOT NULL,template_sha TEXT NOT NULL,template_digest TEXT NOT NULL,policy_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id,family))')
            existing=self._row(db,family);need(existing is None or existing[0]==p,'family_semantic_conflict')
            old=db.execute('SELECT template_sha,template_digest,policy_digest FROM stand_family_semantic_template WHERE scope=? AND source=? AND operator_id=? AND family=?',(*self.key,family)).fetchone()
            identity=(template_sha256,content_digest(t),content_digest(p))
            if old:need(tuple(old)==identity,'family_semantic_template_conflict')
            else:db.execute('INSERT INTO stand_family_semantic_template VALUES(?,?,?,?,?,?,?)',(*self.key,family,*identity))
        return self.prepare(family,manifest_digest,*wire(p),authorize=True)

    def prepare(self,family,manifest_digest,policy_body=None,policy_sha256=None,*,authorize):
        need(authorize is True and is_digest(family) and is_digest(manifest_digest),'family_semantic_approval')
        self.session.authorize('family.semantic.prepare')
        rule,peers,bind,parser_material,fp,m=self._parser_proof(family,manifest_digest)
        if policy_body is None:
            return self.status(family)
        p=_shape(_document(policy_body,policy_sha256),self.identity,family,manifest_digest,content_digest(rule))
        need(now()<p['expires_at_epoch']<=fp['expires_at_epoch'],'family_semantic_policy_inactive')
        mapped={f['capture'] for f in p['catalog']['capabilities']['fields']};unused=set(p['unused_captures']);available={c['name'] for c in rule['captures']}
        if mapped&unused or mapped|unused!=available:
            return {'format':FORMAT,**self.identity,'family':family,'state':'awaiting_authoritative_mapping','reason':'capture_mapping_incomplete','model_calls':0}
        with self.session.atomic() as db:old=self._row(db,family)
        if old:
            need(old[0]==p and old[3]==policy_sha256,'family_semantic_conflict')
            return self.status(family)
        entries,missing=self._select(family,bind,fp,p,m['freeze_cursor'])
        if missing:return {'format':FORMAT,**self.identity,'family':family,'state':'awaiting_evidence','missing_roles':missing,'model_calls':0}
        manifest={'format':MANIFEST,**self.identity,'family':family,'parser_candidate_digest':content_digest(rule),'parser_manifest_digest':manifest_digest,
                  'policy_digest':content_digest(p),'pin':bind['pin'],'rows':entries}
        md=content_digest(manifest)
        need(now()<p['expires_at_epoch'],'family_semantic_policy_inactive')
        with self.session.atomic() as db:
            db.execute('INSERT INTO stand_family_semantic VALUES(?,?,?,?,?,?,?,?,?)',(*self.key,family,js(p),content_digest(p),policy_sha256,js(manifest),md))
        return self.status(family)

    def materialize(self,family,manifest_digest,*,authorize):
        need(authorize is True and is_digest(family) and is_digest(manifest_digest),'family_semantic_material_approval')
        self.session.authorize('family.semantic.material')
        with self.session.atomic() as db:r=self._row(db,family)
        need(r is not None and r[2]==manifest_digest,'family_semantic_manifest_missing')
        p,m,md,_=r
        rule,peers,bind,parser_material,fp,fm=self._parser_proof(family,p['manifest_digest'])
        _shape(p,self.identity,family,p['manifest_digest'],content_digest(rule))
        need(now()<p['expires_at_epoch']<=fp['expires_at_epoch'] and m['pin']==bind['pin'] and m['parser_candidate_digest']==content_digest(rule),'family_semantic_integrity')
        lanes={o:{'training':[],'validation':[],'blind':[]} for o in OWNERS}
        order=[(o,role) for o in OWNERS for role in QUOTAS for _ in range(p['quotas'][role])]
        need(type(m['rows']) is list and len(m['rows'])==len(order),'family_semantic_integrity')
        seen={o:set() for o in OWNERS}
        for entry,(owner,role) in zip(m['rows'],order):
            need(type(entry) is dict and set(entry)=={'owner','role','sample','expected_digest','parser_expected_digest','normalized_expected_digest'}
                 and entry['owner']==owner and entry['role']==role and all(is_digest(entry[k]) for k in ('expected_digest','parser_expected_digest','normalized_expected_digest')),'family_semantic_integrity')
            sample=entry['sample']
            with self.session.atomic() as db:row=db.execute('SELECT * FROM stand_family_sample WHERE scope=? AND source=? AND operator_id=? AND family=? AND input_digest=?',(*self.key,family,sample['input_digest'])).fetchone()
            need(row is not None and self.families._ref(row)==sample,'family_semantic_sample_binding')
            data=self._sample(row,family,bind,fp,p,fm['freeze_cursor'])
            need(data is not None and data[owner] is not None,'family_semantic_evidence_unavailable')
            expected=data[owner];success=expected['outcome']==('normalized' if owner=='normalization' else 'classified')
            category=sample['category'] if success else 'negative';lane=role.split('_',1)[0]
            need(sample['lane']==lane and (success if lane=='training' else role==lane+'_'+category),'family_semantic_lane_binding')
            stage=content_digest(data['parser_expected']['captures'] if owner=='normalization' else data['normalization'])
            need(stage not in seen[owner] and content_digest(expected)==entry['expected_digest'] and content_digest(data['parser_expected'])==entry['parser_expected_digest'] and content_digest(data['normalization'])==entry['normalized_expected_digest'],'family_semantic_expected_changed')
            seen[owner].add(stage)
            lanes[owner][lane].append({**data,'category':category,'expected':expected})
        need(now()<p['expires_at_epoch'],'family_semantic_policy_inactive')
        return {'manifest_digest':md,'policy':p,'parser_rule':rule,'peers':peers,'parser_material':parser_material,'pin':bind['pin'],'lanes':lanes,
                'baseline_rules':self.stand.bundles.rules(bind['pin']),'baseline_examples':self.stand.bundles.evidence(bind['pin'])['examples']}

    def status(self,family):
        need(is_digest(family),'family_semantic_identity')
        with self.session.atomic() as db:r=self._row(db,family)
        return {'format':FORMAT,**self.identity,'family':family,'state':'frozen' if r else 'awaiting_authoritative_mapping','manifest_digest':r[2] if r else None,
                'rows':len(r[1]['rows']) if r else 0,'within_policy_deadline':bool(r and now()<r[0]['expires_at_epoch']),
                'external_model_calls':0,'publication_authority':False,'activation_authority':False,'replay_authority':False}
