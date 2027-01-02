"""Neutral optional draft fields from F05 core roles and implemented primitives.

This is not a class vocabulary, source binding, ground truth, or release policy.
An action dictionary must come from an explicitly owner-approved catalog, or
under an explicit draft-only opt-in use exactly one observed lexical value.
No inferred timezone or unobserved vendor action mapping. Optional draft fields may
be omitted when the current observed capture cannot support them.
"""
from copy import deepcopy
from .normalization_primitives import primitive
from .downstream_checks import ROLES
from .domains.rules import normalization_field_shape

def neutral_normalization_catalog(*,action_dictionary=None,allow_observed_action_enum_proposal=False):
    if type(allow_observed_action_enum_proposal) is not bool or (allow_observed_action_enum_proposal and action_dictionary is not None):raise ValueError("choose an owner action dictionary or draft-only observed action proposal")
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
    return {'fields':fields,**({'allow_observed_action_enum_proposal':True} if allow_observed_action_enum_proposal else {})}

def neutral_taxonomy_catalog():
    """Explicit proposal authority only, no owner-approved class vocabulary."""
    return {'classes':[],'allow_unapproved_proposals':True}

def main(argv=None):
    import argparse
    from .contracts import canonical_json,load_json
    from pathlib import Path
    cli=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);cli.add_argument('--action-dictionary',type=Path);cli.add_argument('--allow-observed-action-enum-draft',action='store_true',help='Draft-only singleton enum key from exact observed action capture; never semantic approval');cli.add_argument('--taxonomy-proposals',action='store_true');args=cli.parse_args(argv)
    if args.taxonomy_proposals:
        if args.action_dictionary or args.allow_observed_action_enum_draft:cli.error('action dictionary/draft permission applies only to normalization')
        print(canonical_json(neutral_taxonomy_catalog()).decode());return 0
    mapping=load_json(args.action_dictionary.read_bytes()) if args.action_dictionary else None
    if args.action_dictionary and mapping is None:cli.error('action dictionary must be an explicit mapping')
    if args.action_dictionary and args.allow_observed_action_enum_draft:cli.error('choose owner dictionary or observed draft permission')
    print(canonical_json(neutral_normalization_catalog(action_dictionary=mapping,allow_observed_action_enum_proposal=args.allow_observed_action_enum_draft)).decode());return 0
if __name__=='__main__':raise SystemExit(main())
