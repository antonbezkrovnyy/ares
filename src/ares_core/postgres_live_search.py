"""PG authority for exact owner-reviewed public queries, never raw values.
No SQLite policy compatibility fallback. Search results remain untrusted tool
material and cannot validate a parser or confer a new tool/route authority.
"""
from .contracts import canonical_json,content_digest,load_json,digest_bytes
from .parser_searxng import PublicSearch,validate_policy,need,FORMAT
from .postgres_control_binding import verify_binding
from .postgres_live_material import _check_claim
from .stand_learning import now


def _identity(q):return {'scope':q.scope,'source':q.source,'operator_id':q.operator}
def _key(q):return q.key[0],q.source,q.operator

def _row(q):
    q._authorized('public_search_read')
    with q.session._native_occurrence_atomic() as db:
        row=db.execute('SELECT binding_digest,origin_digest,body,digest,file_sha,revoked,catalog_sha FROM pg_live_search_policy WHERE scope=%s AND source=%s AND operator_id=%s',_key(q)).fetchone()
    if row is None:return None
    body=bytes(row['body']);p=validate_policy(load_json(body),_identity(q))
    need(content_digest(p)==row['digest'] and digest_bytes(body)==row['file_sha'] and type(row['revoked']) is bool and (row['catalog_sha'] is None or (type(row['catalog_sha']) is str and len(row['catalog_sha'])==64 and all(c in '0123456789abcdef' for c in row['catalog_sha']))),'policy_integrity')
    return body,p,row['digest'],row['file_sha'],row['binding_digest'],row['origin_digest'],row['revoked'],row['catalog_sha']

def _active(row,d):
    return row is not None and not row[6] and now()<row[1]['expires_at_epoch']<=d['expires_at_epoch'] and row[4]==content_digest(d) and row[5]==d['origin_policy_digest']

def install(root,store,body,sha,*,authorize,catalog_sha=None):
    need(authorize is True and type(body) is bytes and 0<len(body)<=65536 and digest_bytes(body)==sha,'approval')
    d,origin,q=verify_binding(root,store);q._authorized('public_search_approve');q.session.require_role('owner');p=validate_policy(load_json(body),_identity(q))
    need(now()<p['expires_at_epoch']<=min(origin['expires_at_epoch'],d['expires_at_epoch']),'deadline')
    pd=content_digest(p);expected=(body,p,pd,sha,content_digest(d),d['origin_policy_digest'],False,catalog_sha)
    with q.session._native_occurrence_atomic() as db:
        old=_row(q)
        if old is not None:need(old==expected,'policy_conflict')
        else:db.execute('INSERT INTO pg_live_search_policy(scope,source,operator_id,binding_digest,origin_digest,body,digest,file_sha,catalog_sha) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*_key(q),expected[4],expected[5],body,pd,sha,catalog_sha))
    return status(root,store)

def install_catalog(root,store,body,sha,*,expires_at_epoch,authorize):
    need(authorize is True and type(body) is bytes and 0<len(body)<=65536 and digest_bytes(body)==sha,'approval')
    fields={'max_queries','max_results','timeout_seconds','max_response_bytes','max_result_chars','topics'};doc=load_json(body)
    need(type(doc) is dict and set(doc)==fields|{'format'} and doc['format']=='ares.parser.searxng.catalog/1','catalog')
    _,_,q=verify_binding(root,store)
    policy={'format':FORMAT,**_identity(q),'expires_at_epoch':expires_at_epoch,'public_query_egress_authorized':True,**{k:doc[k] for k in fields}}
    wire=canonical_json(policy)
    return install(root,store,wire,digest_bytes(wire),authorize=True,catalog_sha=sha)

def revoke(root,store,*,authorize):
    need(authorize is True,'approval');_,_,q=verify_binding(root,store);q._authorized('public_search_revoke');q.session.require_role('owner')
    with q.session._native_occurrence_atomic() as db:
        need(_row(q) is not None,'policy_missing');db.execute('UPDATE pg_live_search_policy SET revoked=TRUE WHERE scope=%s AND source=%s AND operator_id=%s',_key(q))
    return status(root,store)

def status(root,store):
    d,_,q=verify_binding(root,store);row=_row(q)
    return {'configured':row is not None,'enabled':_active(row,d),'policy_digest':row[2] if row else None,'topics':len(row[1]['topics']) if row else 0,'catalog_sha256':row[7] if row else None,'origin_policy_digest':row[5] if row else None,'binding_digest':row[4] if row else None,'public_queries_only':True,'raw_egress_authorized':False,'authority':'postgresql'}

def for_claim(root,store,q,raw,claim,*,transport=None):
    """Never uses `raw` to generate or select search query bytes."""
    d,_,fresh=verify_binding(root,store);need(fresh.key==q.key,'binding');_check_claim(q,claim);row=_row(q)
    if not _active(row,d):return None
    def verify():
        current,_,again=verify_binding(root,store);_check_claim(q,claim)
        return again.key==q.key and current==d and _active(row,current) and _row(q)==row
    return PublicSearch(row[0],row[3],_identity(q),verify=verify,**({} if transport is None else {'transport':transport}))
