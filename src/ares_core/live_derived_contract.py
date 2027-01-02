"""Distinct owner-reviewed derived teaching authority, not synthetic or raw."""
from copy import deepcopy
import re
from .contracts import validate_scope,validate_id
from .domains.rules import token
CATEGORY='live_derived_teaching'
FORMAT='ares.live.derived-teaching/1'
PROVISIONAL_CATEGORY='live_provisional_normalization_draft'
PROVISIONAL_FORMAT='ares.live.provisional-normalization-draft/1'
PROVISIONAL_TAXONOMY_CATEGORY='live_provisional_taxonomy_draft'
PROVISIONAL_TAXONOMY_FORMAT='ares.live.provisional-taxonomy-draft/1'
FIELDS=set('format scope source operator_id domain parent_policy_digest case_id upstream_ref material_digest expires_at_ms'.split())

def category(value):return {PROVISIONAL_FORMAT:PROVISIONAL_CATEGORY,PROVISIONAL_TAXONOMY_FORMAT:PROVISIONAL_TAXONOMY_CATEGORY}.get(value['format'],CATEGORY)

def check_source(value):
    fmt=value.get('format') if type(value) is dict else None;provisional=fmt in (PROVISIONAL_FORMAT,PROVISIONAL_TAXONOMY_FORMAT)
    proof_key='review_receipt_digest' if fmt==PROVISIONAL_FORMAT else 'normalization_draft_receipt_digest'
    domains=('normalization',) if fmt==PROVISIONAL_FORMAT else ('taxonomy',) if fmt==PROVISIONAL_TAXONOMY_FORMAT else ('normalization','taxonomy')
    if type(value) is not dict or set(value)!=(FIELDS|{proof_key,'draft_only'} if provisional else FIELDS) or (not provisional and fmt!=FORMAT) or value['domain'] not in domains:raise ValueError('live_derived.source_binding')
    if provisional and (value['draft_only'] is not True or type(value[proof_key]) is not str or re.fullmatch(r'[0-9a-f]{64}',value[proof_key]) is None):raise ValueError('live_derived.provisional_binding')
    if validate_scope(value['scope'])!=value['scope'] or not token(value['source']):raise ValueError('live_derived.source_binding')
    for key in ('operator_id','case_id'):validate_id(value[key])
    for key in ('parent_policy_digest','material_digest'):
        if type(value[key]) is not str or re.fullmatch('[0-9a-f]{64}',value[key]) is None:raise ValueError('live_derived.source_binding')
    r=value['upstream_ref']
    if type(r) is not dict or set(r)!={'scope','domain','kind','id','version','digest'} or r['scope']!=value['scope'] or r['domain']!=('parser' if value['domain']=='normalization' else 'normalization') or r['kind']!=('provisional_rule' if provisional else 'rule') or not token(r['id']) or type(r['digest']) is not str or not re.fullmatch('[0-9a-f]{64}',r['digest']):raise ValueError('live_derived.upstream_binding')
    if type(value['expires_at_ms']) is not int or not 0<value['expires_at_ms']<=2**53-1:raise ValueError('live_derived.source_binding')
    return deepcopy(value)
