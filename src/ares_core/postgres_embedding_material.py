"""Native PG K08 invocation and measured receipt. Never opens local business state."""
from dataclasses import asdict
from .contracts import content_digest,canonical_json
from .embedding_gateway import EmbeddingGrant,uid
from .knowledge_search import SearchError

def js(x):return canonical_json(x).decode()
def need(ok):
    if not ok:raise SearchError('embedding.gateway_denied')

class PostgreSQLEmbeddingMaterial:
    def __init__(self,session):
        from .postgres import _PostgreSQLSession
        need(type(session) is _PostgreSQLSession);self.session=session
    def __enter__(self):return self
    def __exit__(self,*_):return None
    def _scope(self,scope):need(scope==self.session.scope_key)
    def _by_call(self,scope,call):
        self._scope(scope)
        with self.session._native_occurrence_atomic() as db:r=db.execute('SELECT * FROM k08_grant_v1 WHERE scope=%s AND call=%s',(scope,call)).fetchone()
        need(r is not None);return r
    def _lookup(self,scope,task,pin):
        self._scope(scope)
        with self.session._native_occurrence_atomic() as db:r=db.execute('SELECT * FROM k08_grant_v1 WHERE scope=%s AND task=%s AND pin=%s',(scope,task,content_digest(asdict(pin)))).fetchone()
        need(r is not None and r['active']==1);return r
    def _grant(self,scope,ctx,pin):
        self._scope(scope);task=ctx['task']['id'];need(ctx['task']['scope']==self.session.scope)
        with self.session._native_occurrence_atomic() as db:
            db.execute('INSERT INTO k08_grant_v1 VALUES(%s,%s,%s,%s,%s,%s,%s,1,NULL,NULL,NULL) ON CONFLICT(scope,task,pin) DO NOTHING',(scope,task,content_digest(asdict(pin)),uid(),uid(),uid(),js(ctx)))
            r=self._lookup(scope,task,pin);need(r['context']==js(ctx));return EmbeddingGrant(pin,r['call'],r['op'])
    def _revoke(self,scope,task,pin):
        self._scope(scope)
        with self.session._native_occurrence_atomic() as db:db.execute('UPDATE k08_grant_v1 SET active=0 WHERE scope=%s AND task=%s AND pin=%s',(scope,task,content_digest(asdict(pin))))
    def _claim(self,row,claim):
        self._scope(row['scope'])
        with self.session._native_occurrence_atomic() as db:
            return db.execute('UPDATE k08_grant_v1 SET opened=%s WHERE scope=%s AND call=%s AND active=1 AND opened IS NULL',(js(claim),row['scope'],row['call'])).rowcount==1
    def _reason(self,row,claim,reason):
        self._scope(row['scope'])
        with self.session._native_occurrence_atomic() as db:db.execute('UPDATE k08_grant_v1 SET opened=%s WHERE scope=%s AND call=%s AND opened=%s AND receipt IS NULL',(js(dict(claim,denied=reason)),row['scope'],row['call'],js(claim)))
    def _record(self,row,claim,receipt):
        self._scope(row['scope'])
        with self.session._native_occurrence_atomic() as db:
            db.execute('UPDATE k08_grant_v1 SET receipt=%s,receipt_digest=%s WHERE scope=%s AND call=%s AND opened=%s AND receipt IS NULL',(js(receipt),content_digest(receipt),row['scope'],row['call'],js(claim)))
            saved=self._by_call(row['scope'],row['call'])
            if saved['receipt']!=js(receipt) or saved['opened']!=js(claim):raise SearchError('embedding.outcome_unknown')
            return saved
