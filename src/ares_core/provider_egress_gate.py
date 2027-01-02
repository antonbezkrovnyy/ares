"""Explicit synthetic provider egress admission/receipt gate. No HTTP, DNS or secrets.
Only a trusted future host supplies fixture-origin and protected K05 grant/context ports.
Rate scope is this installation/account ledger, not the provider's global account.
"""
from __future__ import annotations
from dataclasses import asdict
from datetime import datetime,timezone
from fractions import Fraction
import ipaddress,re,sqlite3,time
from functools import wraps
from urllib.parse import urlsplit
from .contracts import canonical_json,content_digest,load_json,validate_contract,validate_id,validate_scope,digest_bytes
from .domains.rules import token
from .experiment_admission import ProviderPlan,CONFIRMED_CHAT_PLAN
from .gateway import ModelRequest,_wire
from ._f04 import check_time
from .state import StateError
from .live_raw_contract import CATEGORY as LIVE_RAW,check_source
from .live_derived_contract import CATEGORY as LIVE_DERIVED,PROVISIONAL_CATEGORY as LIVE_DRAFT,PROVISIONAL_TAXONOMY_CATEGORY as LIVE_TAX_DRAFT,category as derived_category,check_source as check_derived_source
FORMAT='ares.provider.egress.policy/1'
BINDING='ares.provider.egress.binding/1'
RECEIPT='ares.provider.egress.possible-handoff/1'
RATE_SCOPE='one_installation_account_ledger'
LIVE_PROJECTED='live_projected_synthetic_teaching'
EGRESS_CLASSES=('synthetic_fixture',LIVE_PROJECTED,LIVE_RAW)
DERIVED_CLASSES=(LIVE_DERIVED,LIVE_DRAFT,LIVE_TAX_DRAFT)
def _category(p):return p['classification'] if p['classification'] in (LIVE_RAW,*DERIVED_CLASSES) else 'synthetic'

def _matches_policy(p,b,d):
    if b['classification'] in DERIVED_CLASSES:
        x=check_derived_source(b['derived_source'])
        return derived_category(x)==b['classification'] and p['classification']==LIVE_RAW and x['parent_policy_digest']==d and x['domain']==b['domain'] and x['case_id']==b['case_id'] and x['material_digest']==b['origin_manifest_digest'] and b['expires_at_ms']<=x['expires_at_ms']<=p['expires_at_ms'] and all(x[k]==v for k,v in ((k,p[k]) for k in ('scope','source','operator_id')))
    return b['classification']==p['classification'] and (p['classification']!=LIVE_RAW or b['raw_source']==p['raw_source'])
FIELDS=set('format scope source operator_id account_id endpoint model payer route_kind classification secret_version expires_at_ms plan max_handoffs max_input_total max_output_total max_cost max_call_cost input_rate output_rate included_plan_authorized'.split())
BFIELDS=set('format scope source operator_id policy_digest case_id task_ref route_ref domain classification origin_manifest_digest plan_sha256 suite_sha256 expires_at_ms'.split())
MAX_INT=(1<<53)-1
class EgressError(ValueError):pass

def _closed(fn):
    @wraps(fn)
    def call(*args,**kwargs):
        try:return fn(*args,**kwargs)
        except EgressError:raise
        except sqlite3.Error:raise EgressError('egress.store_unavailable') from None
        except StateError as exc:
            if exc.code in ('storage.unavailable','storage.commit_unknown','storage.unsupported_statement','storage.migration_required'):
                raise EgressError('egress.store_unavailable') from None
            raise
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
            raise EgressError('egress.invalid_or_denied') from None
    return call

def need(ok,code):
    if not ok:raise EgressError('egress.'+code)
def is_digest(x):return type(x) is str and len(x)==64 and all(c in '0123456789abcdef' for c in x)
def positive(v):return type(v) is int and 0<v<=MAX_INT
def scope_key(s):return canonical_json(s).decode()
def resource(account):return 'egress.'+validate_id(account)
def clock_ms():return time.time_ns()//1_000_000
def _deadline_ms(s):
    check_time(s);v=datetime.fromisoformat(s.replace('Z','+00:00'))-datetime(1970,1,1,tzinfo=timezone.utc)
    return v.days*86400000+v.seconds*1000+v.microseconds//1000
def _money(m):
    m=validate_contract('Money',m);return m['currency'],Fraction(m['amount'])
def _policy(p,identity):
    need(type(p) is dict and set(p)==(FIELDS|{'raw_source','raw_teaching_authorized'} if p.get('classification')==LIVE_RAW else FIELDS) and p['format']==FORMAT and all(p[k]==v for k,v in identity.items()),'policy_binding')
    if p['classification']==LIVE_RAW:
        raw=check_source(p['raw_source']);need(p['raw_teaching_authorized'] is True and all(raw[k]==v for k,v in identity.items()) and p['endpoint']=='https://api.neuraldeep.ru/v1/chat/completions' and p['model']=='qwen4-unlim-xl' and p['expires_at_ms']<=raw['expires_at_epoch']*1000,'raw_source_policy')
    validate_id(p['account_id']);validate_id(p['secret_version'])
    need(p['classification'] in EGRESS_CLASSES and p['payer']=='customer' and p['route_kind']=='customer_provider','classification')
    endpoint=p['endpoint'];need(type(endpoint) is str and not any(c.isspace() or ord(c)<32 or ord(c)>126 for c in endpoint) and '\\' not in endpoint and '?' not in endpoint and '#' not in endpoint,'endpoint')
    u=urlsplit(endpoint)
    need(u.scheme=='https' and bool(u.hostname) and u.username is None and u.password is None and not(u.query or u.fragment) and u.path.endswith('/chat/completions') and '//' not in u.path and '%' not in u.path and not any(x in ('.','..') for x in u.path.split('/')),'endpoint')
    need(u.port is None or 1<=u.port<=65535,'endpoint')
    host=u.hostname
    try:literal=ipaddress.ip_address(host)
    except ValueError:
        # No DNS lookup in this gate. Reject ambiguous local/literal forms;
        # a future egress broker must verify resolved addresses too.
        need('.' in host and all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',x)
                                 for x in host.split('.')) and not host.lower().endswith('.localhost'),'endpoint')
    else:need(literal.is_global,'endpoint')
    need(type(p['model']) is str and token(p['model']),'model')
    need(type(p['plan']) is dict and set(p['plan'])==set(asdict(CONFIRMED_CHAT_PLAN)),'provider_plan')
    plan=ProviderPlan(**p['plan']);need(all(getattr(plan,k)<=v for k,v in asdict(CONFIRMED_CHAT_PLAN).items()),'provider_plan')
    need(all(positive(p[k]) for k in ('expires_at_ms','max_handoffs','max_input_total','max_output_total')) and type(p['included_plan_authorized']) is bool,'budget')
    c,total=_money(p['max_cost']);c2,per=_money(p['max_call_cost'])
    need(c==c2 and 0<=per<=total,'budget')
    ir=_money({'currency':c,'amount':p['input_rate']})[1];orr=_money({'currency':c,'amount':p['output_rate']})[1]
    need((p['included_plan_authorized'] and ir==orr==total==per==0) or (not p['included_plan_authorized'] and ir>0 and orr>0 and per>0),'included_plan')
    return plan

def _binding(b,identity,digest):
    need(type(b) is dict and set(b)==(BFIELDS|{'raw_source','raw_manifest_digest','raw_material_expires_at_epoch'} if b.get('classification')==LIVE_RAW else BFIELDS|{'derived_source'} if b.get('classification') in DERIVED_CLASSES else BFIELDS) and b['format']==BINDING and all(b[k]==v for k,v in identity.items()) and b['policy_digest']==digest and b['classification'] in (*EGRESS_CLASSES,*DERIVED_CLASSES) and (b['classification']=='synthetic_fixture' or (b['domain']=='normalization' if b['classification']==LIVE_DRAFT else b['domain']=='taxonomy' if b['classification']==LIVE_TAX_DRAFT else b['domain'] in ('normalization','taxonomy') if b['classification']==LIVE_DERIVED else b['domain']=='parser')),'binding')
    if b['classification'] in DERIVED_CLASSES:need(derived_category(check_derived_source(b['derived_source']))==b['classification'],'derived_category')
    if b['classification']==LIVE_RAW:
        raw=check_source(b['raw_source']);need(all(raw[k]==v for k,v in identity.items()) and is_digest(b['raw_manifest_digest']) and type(b['raw_material_expires_at_epoch']) is int and 0<b['expires_at_ms']<=b['raw_material_expires_at_epoch']*1000<=raw['expires_at_epoch']*1000,'raw_source_binding')
    validate_id(b['case_id']);tr=validate_contract('EntityRef',b['task_ref']);rr=validate_contract('PolicyRef',b['route_ref'])
    need(tr['scope']==identity['scope']==rr['entity']['scope'] and tr['kind']=='task' and b['domain'] in ('parser','normalization','taxonomy') and positive(b['expires_at_ms']) and all(is_digest(b[k]) for k in ('origin_manifest_digest','plan_sha256','suite_sha256')),'binding')
    return b
HTTPS_APPROVAL_SCHEMA='CREATE TABLE IF NOT EXISTS provider_https_approval(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id))'
SCHEMA=(HTTPS_APPROVAL_SCHEMA,
'''CREATE TABLE IF NOT EXISTS provider_egress_account(installation TEXT NOT NULL,account_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,highwater_ms INTEGER NOT NULL,PRIMARY KEY(installation,account_id))''',
'''CREATE TABLE IF NOT EXISTS provider_egress_policy(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,file_sha TEXT NOT NULL,revoked INTEGER NOT NULL,PRIMARY KEY(scope,source,operator_id))''',
'''CREATE TABLE IF NOT EXISTS provider_egress_binding(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,task_id TEXT NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,task_id))''',
'''CREATE TABLE IF NOT EXISTS provider_egress_handoff(installation TEXT NOT NULL,account_id TEXT NOT NULL,scope TEXT NOT NULL,call_id TEXT NOT NULL,policy_digest TEXT NOT NULL,recorded_at_ms INTEGER NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,call_id))''',
'''CREATE INDEX IF NOT EXISTS provider_egress_rate ON provider_egress_handoff(installation,account_id,recorded_at_ms)''',
'''CREATE TABLE IF NOT EXISTS provider_egress_rate_permit(installation TEXT NOT NULL,account_id TEXT NOT NULL,scope TEXT NOT NULL,call_id TEXT NOT NULL,policy_digest TEXT NOT NULL,request_digest TEXT NOT NULL,expires_at_ms INTEGER NOT NULL,PRIMARY KEY(scope,call_id))''',
'''CREATE INDEX IF NOT EXISTS provider_egress_permit_rate ON provider_egress_rate_permit(installation,account_id,expires_at_ms)''')

class ProviderEgressGate:
    def __init__(self,session,*,source,operator_id,origin_reader,grant_reader,context_reader,clock=clock_ms):
        need(token(source) and validate_id(operator_id)==session.principal_id and all(callable(x) for x in (origin_reader,grant_reader,context_reader,clock)),'identity')
        self.session=session;self.scope=validate_scope(session.scope);self.identity={'scope':self.scope,'source':source,'operator_id':operator_id};self.key=(session.scope_key,source,operator_id);self.installation=self.scope['installation_id'];self.origin_reader=origin_reader;self.grant_reader=grant_reader;self.context_reader=context_reader;self.clock=clock
        session.require_role('owner');session.authorize('egress.journal')
        with session.atomic() as db:
            for stmt in SCHEMA:db.execute(stmt)
    def _now(self):
        n=self.clock();need(positive(n),'clock');return n
    def _row(self,db):
        r=db.execute('SELECT * FROM provider_egress_policy WHERE scope=? AND source=? AND operator_id=?',self.key).fetchone()
        if r is None:return None
        p=load_json(r['body']);plan=_policy(p,self.identity)
        need(content_digest(p)==r['digest'] and r['revoked'] in (0,1),'policy_integrity')
        return p,plan,r['digest'],bool(r['revoked']),r['file_sha']
    def _account(self,db,p):
        a=db.execute('SELECT * FROM provider_egress_account WHERE installation=? AND account_id=?',(self.installation,p['account_id'])).fetchone()
        need(a is not None,'account_missing');body=load_json(a['body'])
        expected={'installation':self.installation,'account_id':p['account_id'],'plan':p['plan']}
        need(body==expected and content_digest(body)==a['digest'] and type(a['highwater_ms']) is int and a['highwater_ms']>=0,'account_integrity')
        return a
    @_closed
    def install(self,body,sha,*,authorize):
        need(authorize is True and type(body) is bytes and is_digest(sha) and digest_bytes(body)==sha,'approval_required');self.session.authorize('egress.approve')
        try:p=load_json(body);plan=_policy(p,self.identity)
        except EgressError:raise
        except (ValueError,TypeError,KeyError):raise EgressError('egress.policy_invalid') from None
        d=content_digest(p)
        with self.session.atomic() as db:
            old=self._row(db)
            if old:need(old[2]==d and old[4]==sha,'policy_conflict')
            else:
                need(self._now()<p['expires_at_ms'],'policy_expired')
                account={'installation':self.installation,'account_id':p['account_id'],'plan':p['plan']}
                prior=db.execute('SELECT body,digest FROM provider_egress_account WHERE installation=? AND account_id=?',(self.installation,p['account_id'])).fetchone()
                if prior:need(load_json(prior[0])==account and content_digest(account)==prior[1],'account_policy_conflict')
                else:db.execute('INSERT INTO provider_egress_account VALUES(?,?,?,?,0)',(self.installation,p['account_id'],scope_key(account),content_digest(account)))
                db.execute('INSERT INTO provider_egress_policy VALUES(?,?,?,?,?,?,0)',(*self.key,scope_key(p),d,sha))
        return self.status()
    @_closed
    def revoke(self,*,authorize):
        need(authorize is True,'approval_required');self.session.authorize('egress.revoke')
        with self.session.atomic() as db:
            need(self._row(db) is not None,'policy_missing');db.execute('UPDATE provider_egress_policy SET revoked=1 WHERE scope=? AND source=? AND operator_id=?',self.key)
        return self.status()
    def _current(self,db):
        x=self._row(db);need(x is not None and not x[3] and self._now()<x[0]['expires_at_ms'],'policy_inactive')
        return x
    def _origin_grant(self,b):
        expected={k:b[k] for k in ('scope','source','operator_id','case_id','classification','origin_manifest_digest','plan_sha256','suite_sha256')}
        if b['classification']==LIVE_RAW:expected.update(raw_source=b['raw_source'],raw_manifest_digest=b['raw_manifest_digest'],raw_material_expires_at_epoch=b['raw_material_expires_at_epoch'])
        if b['classification'] in DERIVED_CLASSES:expected['derived_source']=b['derived_source']
        try:o=self.origin_reader(b);g=self.grant_reader(b)
        except Exception:raise EgressError('egress.material_denied') from None
        need(o==expected,'origin_denied')
        need(type(g) is dict and g.get('task')==b['task_ref'] and g.get('route')==b['route_ref'] and g.get('domain')==b['domain'] and g.get('category')==_category(b),'grant_denied')
        if b['classification']==LIVE_RAW:need(g.get('live_source')=={**b['raw_source'],'material_manifest_digest':b['raw_manifest_digest'],'material_expires_at_epoch':b['raw_material_expires_at_epoch']},'raw_source_grant')
        if b['classification'] in DERIVED_CLASSES:need(g.get('derived_source')==b['derived_source'],'derived_source_grant')
        until=g.get('available_until')
        need(type(until) is str and self._now()<_deadline_ms(until)<=b['expires_at_ms'],'grant_deadline')
        return _deadline_ms(until)
    def _route(self,db,p,b,plan):
        r=db.execute('SELECT body,revision FROM f04_route WHERE scope=? AND id=?',(self.key[0],b['route_ref']['entity']['id'])).fetchone()
        need(r is not None and r['revision']==b['route_ref']['revision'],'route_stale');q=load_json(r['body'])
        need(q['policy_id']==b['route_ref']['entity']['id'] and q['owner_domain']==b['domain'] and q['provider_resource_key']==resource(p['account_id']) and q['requested_model']==p['model'] and q['payer']==p['payer'] and q['route_kind']==p['route_kind'] and q['allowed_categories']==[_category(b)] and q['enabled'] is True and q['customer_authorized'] is True and q['require_redaction'] is (b['classification'] not in (LIVE_RAW,*DERIVED_CLASSES)),'route_binding')
        need(q['limits']['max_concurrent']<=plan.max_concurrent and q['limits']['max_calls']<=p['max_handoffs'] and q['limits']['max_input_tokens']<=p['max_input_total'] and q['limits']['max_output_tokens']<=p['max_output_total'] and _money(q['limits']['max_cost'])[0]==_money(p['max_cost'])[0] and _money(q['limits']['max_cost'])[1]<=_money(p['max_cost'])[1],'route_budget')
        cap=db.execute('SELECT body FROM f04_limit WHERE installation=? AND dimension=\'provider\' AND bucket=?',(self.installation,resource(p['account_id']))).fetchone()
        need(cap is not None and load_json(cap[0])['max_concurrent']<=plan.max_concurrent,'account_concurrency')
    @_closed
    def bind(self,b,*,authorize):
        need(authorize is True,'approval_required');self.session.authorize('egress.bind')
        with self.session.atomic() as db:
            p,plan,d,_,_=self._current(db);_binding(b,self.identity,d);need(_matches_policy(p,b,d) and (b['classification']!=LIVE_RAW or b['raw_material_expires_at_epoch']*1000<=self._now()+p['raw_source']['max_raw_ttl_seconds']*1000),'binding_classification');need(self._now()<b['expires_at_ms']<=p['expires_at_ms'],'binding_deadline')
            task=self.session.get_task(b['task_ref']['id']);need(task['scope']==self.scope and task['owner_domain']==b['domain'],'task_binding')
            self._route(db,p,b,plan);self._origin_grant(b)
            h=content_digest(b);old=db.execute('SELECT body,digest FROM provider_egress_binding WHERE scope=? AND task_id=?',(self.key[0],b['task_ref']['id'])).fetchone()
            if old:need(load_json(old[0])==b and old[1]==h,'binding_conflict')
            else:db.execute('INSERT INTO provider_egress_binding VALUES(?,?,?,?,?,?)',(*self.key,b['task_ref']['id'],scope_key(b),h))
        return {'binding_digest':h,'policy_digest':d,'classification':b['classification']}
    def _request(self,db,r):
        need(isinstance(r,ModelRequest) and r.scope==self.scope and r.data_categories in (('synthetic',),(LIVE_RAW,),(LIVE_DERIVED,),(LIVE_DRAFT,),(LIVE_TAX_DRAFT,)) and type(r.context_ref) is dict and r.context_ref.get('category')==r.data_categories[0],'request_binding')
        try:
            for v in (r.call_id,r.operation_id,r.attempt_id,r.step_id):validate_id(v)
            tr=validate_contract('EntityRef',r.task_ref);rr=validate_contract('PolicyRef',r.route_policy_ref)
            cr=validate_contract('ProtectedRef',r.context_ref)
            need(tr['scope']==rr['entity']['scope']==cr['version']['entity']['scope']==self.scope
                 and tr['kind']=='task' and rr['entity']['kind']=='policy'
                 and 'content_digest' in cr['version'] and positive(r.epoch)
                 and r.permission_context=='scoped.research','request_binding')
        except EgressError:raise
        except (ValueError,TypeError,KeyError,AttributeError):raise EgressError('egress.request_binding') from None
        p,plan,d,_,_=self._current(db);account=self._account(db,p);now=self._now();need(now>=account['highwater_ms'],'clock_regression')
        try:self.session.assert_attempt(r.task_ref['id'],epoch=r.epoch,attempt_id=r.attempt_id)
        except Exception:raise EgressError('egress.attempt_denied') from None
        admission=db.execute('SELECT id,state,expires FROM f04_admission WHERE scope=? AND task=? AND attempt=? AND epoch=?',
                             (self.key[0],r.task_ref['id'],r.attempt_id,r.epoch)).fetchone()
        need(admission is not None and admission['state']=='granted' and now<_deadline_ms(admission['expires']),'attempt_denied')
        row=db.execute('SELECT * FROM provider_egress_binding WHERE scope=? AND task_id=?',(self.key[0],r.task_ref['id'])).fetchone();need(row is not None,'binding_missing')
        b=load_json(row['body']);_binding(b,self.identity,d);need(_matches_policy(p,b,d) and r.data_categories==(_category(b),),'binding_classification');need(content_digest(b)==row['digest'] and r.task_ref==b['task_ref'] and r.route_policy_ref==b['route_ref'] and r.requested_model==p['model'] and r.route_kind==p['route_kind'] and r.payer==p['payer'],'request_binding')
        need(now<_deadline_ms(r.deadline)<=b['expires_at_ms']<=p['expires_at_ms'],'request_deadline')
        self._route(db,p,b,plan);grant_until=self._origin_grant(b);need(_deadline_ms(r.deadline)<=grant_until,'grant_deadline')
        try:ctx=self.context_reader(r,b)
        except Exception:raise EgressError('egress.context_denied') from None
        need(ctx=={'task_ref':r.task_ref,'route_ref':r.route_policy_ref,'context_ref_digest':content_digest(r.context_ref),'category':_category(b)},'context_denied')
        try:plan.enforce(r.estimated_input_tokens,r.estimated_output_tokens)
        except ValueError:raise EgressError('egress.context_budget') from None
        c,amount=_money(r.estimated_max_cost);cur,per=_money(p['max_call_cost'])
        estimate=(Fraction(p['input_rate'])*r.estimated_input_tokens+Fraction(p['output_rate'])*r.estimated_output_tokens)/1000000
        need(c==cur and estimate<=amount<=per,'request_cost')
        # Trusted local validation may take time. Recheck the deadline and
        # clock immediately before the possible-handoff transaction commits.
        latest=self._now();need(latest>=now and latest>=account['highwater_ms'],'clock_regression')
        need(latest<min(_deadline_ms(r.deadline),grant_until,b['expires_at_ms'],p['expires_at_ms'],_deadline_ms(admission['expires'])),'request_deadline')
        if r.context_ref.get('available_until') is not None:
            need(latest<_deadline_ms(r.context_ref['available_until']),'context_denied')
        return p,plan,d,b,account,latest
    def _receipt(self,row):
        d=load_json(row['body'])
        need(type(d) is dict and set(d)==set('format installation account_id scope source case_id task_id call_id operation_id policy_digest binding_digest payload_digest recorded_at_ms estimated_input_tokens estimated_output_tokens estimated_max_cost'.split()) and d['format']==RECEIPT and content_digest(d)==row['digest'] and d['installation']==row['installation'] and d['account_id']==row['account_id'] and scope_key(d['scope'])==row['scope'] and d['call_id']==row['call_id'] and d['policy_digest']==row['policy_digest'] and d['recorded_at_ms']==row['recorded_at_ms'],'receipt_integrity')
        need(d['scope']['installation_id']==d['installation'] and token(d['source']) and all(positive(d[k]) for k in ('recorded_at_ms','estimated_input_tokens','estimated_output_tokens')) and all(is_digest(d[k]) for k in ('policy_digest','binding_digest','payload_digest')),'receipt_integrity')
        validate_scope(d['scope'])
        for k in ('installation','account_id','case_id','task_id','call_id','operation_id'):validate_id(d[k])
        _money(d['estimated_max_cost'])
        return d
    def _rate(self,db,p,plan,account,now,*,exclude_call=None):
        last=db.execute('SELECT max(recorded_at_ms) FROM provider_egress_handoff WHERE installation=? AND account_id=?',(self.installation,p['account_id'])).fetchone()[0]
        need((last or 0)==account['highwater_ms'] and now>=account['highwater_ms'],'clock_regression')
        rows=db.execute('SELECT * FROM provider_egress_handoff WHERE installation=? AND account_id=? AND recorded_at_ms>? ORDER BY recorded_at_ms',(self.installation,p['account_id'],now-60000)).fetchall()
        stamps=[self._receipt(r)['recorded_at_ms'] for r in rows]
        releases=[stamp+60000 for stamp in stamps]
        permits=db.execute('SELECT scope,call_id,expires_at_ms FROM provider_egress_rate_permit WHERE installation=? AND account_id=? AND expires_at_ms>?',(self.installation,p['account_id'],now)).fetchall()
        releases.extend(row['expires_at_ms'] for row in permits if (row['scope'],row['call_id'])!=(self.key[0],exclude_call))
        if len(releases)>=plan.requests_per_minute:return max(1,sorted(releases)[len(releases)-plan.requests_per_minute]-now)
        return 0
    def _permit(self,db,p,d,r,now):
        row=db.execute('SELECT * FROM provider_egress_rate_permit WHERE scope=? AND call_id=?',(self.key[0],r.call_id)).fetchone()
        if row is not None:
            need(row['installation']==self.installation and row['account_id']==p['account_id'] and row['policy_digest']==d and row['request_digest']==content_digest(_wire(r)) and row['expires_at_ms']==_deadline_ms(r.deadline) and now<row['expires_at_ms'],'rate_permit_binding')
        return row
    def _budget(self,db,p,d,r):
        c,total=_money(p['max_cost']);_,cost=_money(r.estimated_max_cost);calls=1;ti=r.estimated_input_tokens;to=r.estimated_output_tokens
        for row in db.execute('SELECT * FROM provider_egress_handoff WHERE installation=? AND account_id=? AND scope=? AND policy_digest=?',(self.installation,p['account_id'],self.key[0],d)):
            h=self._receipt(row);cc,a=_money(h['estimated_max_cost']);need(cc==c,'receipt_integrity')
            calls+=1;ti+=h['estimated_input_tokens'];to+=h['estimated_output_tokens'];cost+=a
        need(calls<=p['max_handoffs'] and ti<=p['max_input_total'] and to<=p['max_output_total'] and cost<=total,'policy_budget')
    def _slots(self,db,p):
        return db.execute('SELECT count(*) FROM f04_call WHERE installation=? AND provider=? AND state NOT IN (\'settled\',\'released\')',(self.installation,resource(p['account_id']))).fetchone()[0]
    def _slot_limit(self,db,p,plan):
        cap=db.execute("SELECT body FROM f04_limit WHERE installation=? AND dimension='provider' AND bucket=?",
                       (self.installation,resource(p['account_id']))).fetchone()
        need(cap is not None,'account_concurrency')
        n=load_json(cap[0])['max_concurrent']
        need(type(n) is int and 0<=n<=plan.max_concurrent,'account_concurrency')
        return n
    @_closed
    def before_intent(self,r):
        """Reserve one durable RPM permit for live raw, advisory for legacy. Never sleep or dispatch."""
        self.session.authorize('egress.preflight')
        with self.session.atomic() as db:
            p,plan,d,b,a,now=self._request(db,r);self._budget(db,p,d,r)
            if db.execute('SELECT 1 FROM provider_egress_handoff WHERE scope=? AND call_id=?',(self.key[0],r.call_id)).fetchone():raise EgressError('egress.duplicate_handoff')
            raw=p['classification']==LIVE_RAW
            db.execute('DELETE FROM provider_egress_rate_permit WHERE installation=? AND account_id=? AND expires_at_ms<=?',(self.installation,p['account_id'],now))
            permit=self._permit(db,p,d,r,now) if raw else None
            delay=self._rate(db,p,plan,a,now,exclude_call=r.call_id if permit is not None else None)
            if delay:
                if not raw:need(now+delay<min(_deadline_ms(r.deadline),b['expires_at_ms'],p['expires_at_ms']),'rate_deadline')
                return {'allowed':False,'reason':'egress.rate_deferred','retry_after_ms':delay,'rate_scope':RATE_SCOPE}
            if self._slots(db,p)>=self._slot_limit(db,p,plan):return {'allowed':False,'reason':'egress.concurrent_deferred','retry_after_ms':None,'rate_scope':RATE_SCOPE}
            if raw and permit is None:db.execute('INSERT INTO provider_egress_rate_permit VALUES(?,?,?,?,?,?,?)',(self.installation,p['account_id'],self.key[0],r.call_id,d,content_digest(_wire(r)),_deadline_ms(r.deadline)))
            return {'allowed':True,'reason':None,'retry_after_ms':0,'rate_scope':RATE_SCOPE}
    def _dispatch_row(self,db,r,p,now):
        f=db.execute('SELECT * FROM f04_call WHERE scope=? AND call_id=?',(self.key[0],r.call_id)).fetchone()
        need(f is not None and f['state']=='dispatched' and f['operation_id']==r.operation_id and f['task_id']==r.task_ref['id'] and f['attempt_id']==r.attempt_id and f['epoch']==r.epoch and f['provider']==resource(p['account_id']) and f['installation']==self.installation and load_json(f['request'])==_wire(r) and f['request_digest']==content_digest({'actor':self.session.principal,'request':_wire(r)}),'dispatch_binding')
        need(now<_deadline_ms(f['lease_expires_at']),'dispatch_lease_expired')
        adm=db.execute('SELECT task,attempt,epoch,state,expires FROM f04_admission WHERE scope=? AND id=?',
                       (self.key[0],f['admission_id'])).fetchone()
        need(adm is not None and (adm['task'],adm['attempt'],adm['epoch'],adm['state'])==
             (r.task_ref['id'],r.attempt_id,r.epoch,'granted') and now<_deadline_ms(adm['expires']),'dispatch_binding')
        return f
    @_closed
    def record_handoff(self,r,payload_digest):
        """Trusted after actual F04 DISPATCHED, immediately before mock/real transport handoff.
        Possible handoff receipt is irreversible and not proof of actual POST or charge.
        """
        need(is_digest(payload_digest),'payload_digest');self.session.authorize('egress.handoff')
        with self.session.atomic() as db:
            p,plan,d,b,a,now=self._request(db,r)
            need(not db.execute('SELECT 1 FROM provider_egress_handoff WHERE scope=? AND call_id=?',(self.key[0],r.call_id)).fetchone(),'duplicate_handoff')
            self._dispatch_row(db,r,p,now)
            need(self._slots(db,p)<=self._slot_limit(db,p,plan),'account_concurrency')
            raw=p['classification']==LIVE_RAW
            if raw:need(self._permit(db,p,d,r,now) is not None,'rate_permit_missing')
            need(self._rate(db,p,plan,a,now,exclude_call=r.call_id if raw else None)==0,'rate_denied');self._budget(db,p,d,r)
            h={'format':RECEIPT,'installation':self.installation,'account_id':p['account_id'],'scope':self.scope,'source':self.identity['source'],'case_id':b['case_id'],'task_id':r.task_ref['id'],'call_id':r.call_id,'operation_id':r.operation_id,'policy_digest':d,'binding_digest':content_digest(b),'payload_digest':payload_digest,'recorded_at_ms':now,'estimated_input_tokens':r.estimated_input_tokens,'estimated_output_tokens':r.estimated_output_tokens,'estimated_max_cost':r.estimated_max_cost}
            digest=content_digest(h);db.execute('INSERT INTO provider_egress_handoff VALUES(?,?,?,?,?,?,?,?)',(self.installation,p['account_id'],self.key[0],r.call_id,d,now,scope_key(h),digest))
            if raw:need(db.execute('DELETE FROM provider_egress_rate_permit WHERE scope=? AND call_id=?',(self.key[0],r.call_id)).rowcount==1,'rate_permit_missing')
            db.execute('UPDATE provider_egress_account SET highwater_ms=? WHERE installation=? AND account_id=?',(now,self.installation,p['account_id']))
        return {'receipt_digest':digest,'possible_handoff':True,'rate_scope':RATE_SCOPE,'call_id':r.call_id}
    @_closed
    def confirm_handoff(self,r,payload_digest,receipt_digest):
        """Readback only: recheck the exact committed possible receipt before one local handoff."""
        need(is_digest(payload_digest) and is_digest(receipt_digest),'payload_digest')
        self.session.authorize('egress.handoff_confirm')
        with self.session.atomic() as db:
            p,plan,d,b,a,now=self._request(db,r)
            self._dispatch_row(db,r,p,now)
            row=db.execute('SELECT * FROM provider_egress_handoff WHERE scope=? AND call_id=?',(self.key[0],r.call_id)).fetchone()
            need(row is not None,'handoff_missing')
            h=self._receipt(row)
            need(row['digest']==receipt_digest and h['payload_digest']==payload_digest
                 and h['binding_digest']==content_digest(b) and h['policy_digest']==d
                 and h['account_id']==p['account_id'] and h['task_id']==r.task_ref['id']
                 and h['operation_id']==r.operation_id,'handoff_binding')
            need(self._slots(db,p)<=self._slot_limit(db,p,plan),'account_concurrency')
        return True

    @_closed
    def mock_handoff(self,r,payload_digest,*,sink,authorize_mock):
        """Trusted local test double receives only safe metadata; no sockets/credentials/payload."""
        need(authorize_mock is True and callable(sink),'mock_approval')
        receipt=self.record_handoff(r,payload_digest)
        try:sink(dict(receipt))
        except Exception:raise EgressError('egress.mock_handoff_uncertain') from None
        return receipt
    @_closed
    def status(self):
        with self.session.atomic() as db:
            x=self._row(db)
            if x is None:return {'enabled':False,'network_mode':'none','rate_scope':RATE_SCOPE,'possible_handoffs':0}
            p,plan,d,revoked,_=x;a=self._account(db,p);now=self._now()
            summary=db.execute('SELECT count(*),max(recorded_at_ms) FROM provider_egress_handoff WHERE installation=? AND account_id=?',(self.installation,p['account_id'])).fetchone()
            need((summary[1] or 0)==a['highwater_ms'],'account_integrity')
            total=summary[0]
            # A possible handoff is not an observed provider execution.
            actual_calls=None if db.execute('SELECT count(*) FROM provider_https_approval').fetchone()[0] else 0
            return {'enabled':not revoked and now<p['expires_at_ms'] and now>=a['highwater_ms'],'network_mode':'none','rate_scope':RATE_SCOPE,'policy_digest':d,'revoked':revoked,'possible_handoffs':total,'max_concurrent':plan.max_concurrent,'requests_per_minute':plan.requests_per_minute,'context_tokens':plan.context_tokens,'max_completion_tokens':plan.max_completion_tokens,'clock_regression':now<a['highwater_ms'],'actual_provider_calls':actual_calls}
