"""Neutral optional draft fields from F05 core roles and implemented primitives.

This is not a class vocabulary, source binding, ground truth, or release policy.
An action dictionary must come from an explicitly owner-approved catalog; no
inferred timezone or guessed vendor action mapping. Optional draft fields may
be omitted when the current observed capture cannot support them.
"""
from copy import deepcopy
from .normalization_primitives import primitive
from .downstream_checks import ROLES
from .domains.rules import normalization_field_shape

def neutral_normalization_catalog(*,action_dictionary=None):
    roles={'event_time':'utc-timestamp','action':'nonempty-string','subject':'nonempty-string','object':'nonempty-string'}
    assert tuple(roles)==ROLES
    extras={'size_bytes':'uint-bytes','count':'uint-count','port':'uint-port'}
    fields=[]
    for name,op in {**roles,**extras}.items():
        mapping={}
        if name=='action' and action_dictionary is not None:op='enum';mapping=deepcopy(action_dictionary)
        pin=primitive(op);f={'operation':op,'unit':pin['unit'],'mapping':mapping}
        normalization_field_shape({**f,'name':name,'capture':'catalog_placeholder','required':False})
        fields.append({'name':name,'required':False,'allowed':[f]})
    return {'fields':fields}

def main(argv=None):
    import argparse
    from .contracts import canonical_json,load_json
    from pathlib import Path
    cli=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);cli.add_argument('--action-dictionary',type=Path);args=cli.parse_args(argv)
    mapping=load_json(args.action_dictionary.read_bytes()) if args.action_dictionary else None
    if args.action_dictionary and mapping is None:cli.error('action dictionary must be an explicit mapping')
    print(canonical_json(neutral_normalization_catalog(action_dictionary=mapping)).decode());return 0
if __name__=='__main__':raise SystemExit(main())
