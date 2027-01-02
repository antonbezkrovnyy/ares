"""Owner-local Rust taxonomy stage diagnostics; never release or activation evidence."""
from copy import deepcopy
from pathlib import Path
from .compiler import _lower_rule
from .contracts import canonical_json,content_digest,validate_scope
from .domains import RuleSet,classify
from .domains.rules import require
from .downstream_checks import check_envelope
from .normalization_native_preview import compile_normalization_preview

FORMAT='ares.ir.taxonomy-preview/1.0.0'

def _rules(parser,normalizer,taxonomy,parser_components,module_definitions):
    rules=[taxonomy] if type(taxonomy) is dict else taxonomy
    require(type(rules) is list and bool(rules),'taxonomy.preview_rules')
    return RuleSet([parser],[normalizer],rules,parser_components=parser_components,module_definitions=module_definitions)

def compile_taxonomy_preview(scope,parser,normalizer,taxonomy,*,parser_components=None,module_definitions=None):
    validate_scope(scope)
    view=_rules(parser,normalizer,taxonomy,parser_components,module_definitions).to_dict()
    artifact={'format':FORMAT,'scope':deepcopy(scope),
              'normalization_preview':compile_normalization_preview(scope,parser,normalizer,parser_components=parser_components),
              'taxonomies':[_lower_rule(t) for t in view['taxonomies']],
              'module_definitions':[_lower_rule(m) for m in view.get('module_definitions',[])]}
    artifact['artifact_digest']=content_digest(artifact)
    require(len(canonical_json(artifact))<=256*1024,'taxonomy.preview_bounds')
    return artifact

def native_taxonomy_stage(runtime,scope,parser,normalizer,taxonomy,upstream_ref,envelopes,*,parser_components=None,module_definitions=None):
    """Independent typed normalization stages; Python/native exact parity, no fallback."""
    from .f07_pilot import RustRuntime
    require(type(runtime) is RustRuntime and 0<len(envelopes)<=256,'taxonomy.preview_runtime')
    artifact=compile_taxonomy_preview(scope,parser,normalizer,taxonomy,parser_components=parser_components,module_definitions=module_definitions)
    rows=[]
    for env in envelopes:
        check_envelope('taxonomy',env,upstream_ref,normalizer,parser)
        require(env['scope']==scope,'taxonomy.preview_scope')
        rows.append({'scope':scope,'source':parser['source'],'observation_id':env['observation_id'],'stage':env['stage']})
    native=RustRuntime(Path(runtime.binary),isolated_environment=True)._call('taxonomy-preview',artifact,rows)
    view=_rules(parser,normalizer,taxonomy,parser_components,module_definitions)
    reference=[classify(view,x['stage']) for x in envelopes]
    require(type(native) is list and canonical_json(native)==canonical_json(reference),'taxonomy.native_parity')
    return native,artifact['artifact_digest']
