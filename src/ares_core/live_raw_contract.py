"""Distinct source-bound raw-teaching authority, never a synthetic fixture label.

Metadata only. Runtime origin/material revalidation is the trusted composition's
responsibility, not a consequence of validating this wire shape.
"""
from copy import deepcopy
import re
from .contracts import validate_scope,validate_id
from .domains.rules import token
from .runtime_live_origin import CLASSES
CATEGORY='live_raw_teaching'
SOURCE_FIELDS={'scope','source','operator_id','runtime_stream_id','generation_id','classification','collector_config_sha256','origin_policy_digest','expires_at_epoch','max_raw_ttl_seconds'}
MATERIAL_FIELDS=SOURCE_FIELDS|{'material_manifest_digest','material_expires_at_epoch'}

def check_source(value,*,material=False):
    if type(value) is not dict or set(value)!=(MATERIAL_FIELDS if material else SOURCE_FIELDS):raise ValueError('live_raw.source_binding')
    if validate_scope(value['scope'])!=value['scope'] or not token(value['source']) or value['classification'] not in CLASSES:raise ValueError('live_raw.source_binding')
    for k in ('operator_id','runtime_stream_id','generation_id'):
        if validate_id(value[k])!=value[k]:raise ValueError('live_raw.source_binding')
    for k in ('collector_config_sha256','origin_policy_digest')+(('material_manifest_digest',) if material else ()):
        if type(value[k]) is not str or re.fullmatch('[a-f0-9]{64}',value[k]) is None:raise ValueError('live_raw.source_binding')
    for k in ('expires_at_epoch','max_raw_ttl_seconds'):
        if type(value[k]) is not int or not 0<value[k]<=2**53-1:raise ValueError('live_raw.source_binding')
    if material and (type(value['material_expires_at_epoch']) is not int or not 0<value['material_expires_at_epoch']<=value['expires_at_epoch']):raise ValueError('live_raw.source_binding')
    return deepcopy(value)
