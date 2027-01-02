"""Distinct F03 candidate-only live lexical validation; never a release gate.

One observed input may prove full consumption and capture provenance, not
semantic accuracy or generalization. Independent acceptance remains mandatory.
"""
from copy import deepcopy
from dataclasses import replace
from uuid import uuid4
from .contracts import canonical_json,content_digest,digest_bytes,load_json
from .domains.rules import capture_path,ref
from .compiler import compile_parser_preview
from .f07_pilot import RustRuntime
from .parser_controls import check_rule,run_parser
from .parser_research import ParserResearchDomain,_ref
from .engine_types import Validation

TASK='research_parser_live_lexical'
FORMAT='ares.live.parser.lexical-proof/1'
CONTRACT={'purpose':'lexical_candidate_only','instruction':'Use actual observed training only. Capture lexical values and consume the full record. Do not copy the full raw record into a rule. The candidate is not independently validated; capture semantics are unverified.'}

def _rows(native,rules,scope,source,rows):
    artifact=compile_parser_preview(list(rules))
    records=[{'scope':scope,'source':source,'observation_id':str(uuid4()),'raw':raw} for raw in rows]
    result=native._call('parse-preview',artifact,records)
    if type(result) is not list or len(result)!=len(rows):raise ValueError('live_lexical.native_shape')
    return result

def lexical_proof(runtime,scope,source,rule,peers,training,prior_rows):
    rule=check_rule(rule);target=ref(rule);native=RustRuntime(runtime,isolated_environment=True)
    if rule['source']!=source or not training or not prior_rows:raise ValueError('live_lexical.binding')
    values=[];good=True
    codec=rule['codec']
    for raw,actual,alone in zip(training,_rows(native,[*peers,rule],scope,source,training),_rows(native,[rule],scope,source,training)):
        observed=run_parser(rule,raw,source=source,competing_rules=peers)
        parity=all(observed.get(k)==v for k,v in actual.items())
        exact=actual['outcome']=='unique_match' and actual.get('parser')==target and actual['matched_parsers']==[target] and alone==actual and observed.get('residual')==''
        caps=actual.get('captures') or {};provenance=bool(caps) and set(caps)=={x['name'] for x in rule['captures']}
        if provenance:
            if codec=='json-object':
                decoded=load_json(raw);provenance=type(decoded) is dict
            elif codec=='ordered-kv':
                decoded={}
                for part in raw.split(' ')[1:]:
                    if part.count('=')!=1:provenance=False;break
                    k,v=part.split('=',1)
                    if k in decoded:provenance=False;break
                    decoded[k]=v
            elif codec=='literal-template':decoded=None
            else:decoded=None;provenance=False
            for c in rule['captures']:
                x=caps[c['name']];key=c['key'];present=x.get('state')=='present';provenance &= x.get('path')==capture_path(codec,key) and (present or not c['required'])
                if codec in ('json-object','ordered-kv'):
                    provenance &= type(decoded) is dict and present==(key in decoded) and (not present or x.get('value')==decoded[key])
                elif codec=='literal-template':provenance &= present and type(x.get('value')) is str and bool(x['value']) and x['value'] in raw
        no_copy=canonical_json(raw) not in canonical_json(rule)
        ok=bool(parity and exact and provenance and no_copy);good &= ok
        values.append({'input_digest':digest_bytes(raw.encode('utf-8','strict')),'native_result_digest':content_digest(actual),'reference_parity':parity,'full_consumption':exact,'capture_provenance':bool(provenance),'full_raw_copy_absent':no_copy,'capture_count':len(caps),'passed':ok})
    left=_rows(native,peers,scope,source,prior_rows);right=_rows(native,[*peers,rule],scope,source,prior_rows);regression=left==right
    # Deterministic owner-local structural challenge, not semantic answer labels.
    # A legitimate free-form grammar may admit a challenge: stage remains honest
    # but it is not eligible even for the separate provisional overlay.
    negatives=['ARES_LEXICAL_CONTROL_UNRELATED']+[raw+' __ARES_INVALID_TRAILING_CONTROL__' for raw in training if len((raw+' __ARES_INVALID_TRAILING_CONTROL__').encode())<=4096]
    rejected=_rows(native,[rule],scope,source,negatives);negative_ok=len(negatives)==len(training)+1 and all(x['outcome']=='unknown_format' for x in rejected)
    return {'format':FORMAT,'passed':bool(good and regression),'candidate_digest':content_digest(rule),'training':values,'prior_regression_passed':regression,'prior_rows':len(prior_rows),'structural_negative_controls':len(negatives),'structural_negative_passed':negative_ok,'structural_negative_digest':content_digest(rejected),'provisional_eligible':bool(good and regression and negative_ok),'capture_semantics_verified':False,'independent_controls_passed':False,'publication_authority':False,'activation_authority':False}

class LiveLexicalResearchDomain(ParserResearchDomain):
    """Existing F03 tools, with a different task/validator and memory-only raw.

    parser.evaluate deliberately remains false without independent controls;
    parser.run and the candidate-only validator report observed lexical behavior.
    """
    def __init__(self,scope,*,source,rule_id,training,competing_rules,live_raw_source,runtime,prior_rows,catalog=None,semantic_query=None,web_search=None):
        super().__init__(scope,source=source,rule_id=rule_id,training=training,controls=[],competing_rules=competing_rules,store_path=':memory:',live_raw_source=live_raw_source,owner_contract=CONTRACT,catalog=catalog,semantic_query=semantic_query,web_search=web_search)
        self._native=runtime;self._prior_rows=tuple(prior_rows)
        self.descriptor=replace(self.descriptor,definition_ref=_ref(self.scope,'descriptor',{'profile':FORMAT,'tools':[x.definition_ref for x in self.descriptor.tools]}),instruction_ref=_ref(self.scope,'instruction',CONTRACT),validator_ref=_ref(self.scope,'validator',{'id':'parser.live.lexical.candidate.v1','format':FORMAT}),task_types=(TASK,))
    @property
    def goal_criteria(self):return {'criterion':'live_lexical_candidate_only','owner':'parser','capture_semantics_verified':False,'independent_acceptance_required':True}
    def _bound(self,task):return task.get('scope')==self.scope and task.get('kind')==TASK and task.get('owner_domain')=='parser' and task.get('input_refs')==self._inputs and not task.get('baseline_refs') and task.get('goal_criteria')==self.goal_criteria
    def validate(self,task,candidate_ref):
        validator=deepcopy(self.descriptor.validator_ref)
        if not self._bound(task):return Validation(False,candidate_ref,validator,())
        try:rule=self.rule_for_candidate(task['task_id'],candidate_ref);proof=lexical_proof(self._native,self.scope,self._source,rule,self._peers,self._training,self._prior_rows)
        except Exception:return Validation(False,candidate_ref,validator,())
        receipt={'candidate':candidate_ref,'validator':validator,'inputs':self.task_inputs,'proof':proof};proof_ref=_ref(self.scope,'validation_report',receipt)
        with self._transaction():self._put(task['task_id'],'evidence',proof_ref['content_digest'],{'ref':proof_ref,'value':receipt})
        return Validation(proof['passed'],deepcopy(candidate_ref),validator,(proof_ref,))
