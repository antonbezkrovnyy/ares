"""Distinct owner-reviewed derived teaching authority, not synthetic or raw."""
from copy import deepcopy
import re
from .contracts import validate_scope,validate_id
from .domains.rules import token
CATEGORY='live_derived_teaching'
FORMAT='ares.live.derived-teaching/1'
FIELDS=set('format scope source operator_id domain parent_policy_digest case_id upstream_ref material_digest expires_at_ms'.split())

def check_source(value):
    if type(value) is not dict or set(value)!=FIELDS or value['format']!=FORMAT or value['domain'] not in ('normalization','taxonomy'):raise ValueError('live_derived.source_binding')
    if validate_scope(value['scope'])!=value['scope'] or not token(value['source']):raise ValueError('live_derived.source_binding')
    for key in ('operator_id','case_id'):validate_id(value[key])
    for key in ('parent_policy_digest','material_digest'):
        if type(value[key]) is not str or re.fullmatch('[0-9a-f]{64}',value[key]) is None:raise ValueError('live_derived.source_binding')
    r=value['upstream_ref']
    if type(r) is not dict or set(r)!={'scope','domain','kind','id','version','digest'} or r['scope']!=value['scope'] or r['domain']!=('parser' if value['domain']=='normalization' else 'normalization') or r['kind']!='rule' or not token(r['id']) or type(r['digest']) is not str or not re.fullmatch('[0-9a-f]{64}',r['digest']):raise ValueError('live_derived.upstream_binding')
    if type(value['expires_at_ms']) is not int or not 0<value['expires_at_ms']<=2**53-1:raise ValueError('live_derived.source_binding')
    return deepcopy(value)
