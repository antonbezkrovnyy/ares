"""Actual restricted PostgreSQL K08/F04 and K01 metadata; ordinary tests fake HTTPS only."""
import os,io,json,secrets,unittest,time,http.client
from contextlib import contextmanager
from types import SimpleNamespace
from ares_core.contracts import canonical_json,content_digest
from pathlib import Path
from unittest.mock import patch
from threading import Event
from uuid import uuid4
from datetime import datetime,timezone,timedelta
from ares_core.f07_pilot import runtime_binary
from ares_core.postgres import PostgreSQLStateStore
from ares_core.postgres_control_binding import configure,verify_binding
from ares_core.postgres_live_https import provision as chat_provision
from ares_core.postgres_live_embedding import provision,for_claim,index_tick,policy,active_policy,FORMAT,LEGACY_FORMAT,DIR
from ares_core.postgres_f07_bridge import scan_once
from ares_core.knowledge_registry import PostgreSQLKnowledgeRegistry,migrate_knowledge_postgres
from ares_core.stand_pg_occurrence_compose import TABLES,INSERTS,UPDATES,DELETES,SEQUENCE
from ares_core._f04 import timestamp
from test_embedding_gateway import gate
import test_postgres_occurrence_control as fixture
DSN=os.environ.get('ARES_TEST_POSTGRES_DSN')
uid=lambda:str(uuid4())
# Exact independent synthetic egress corpus, never caller supplied.
DOCUMENT=canonical_json({'projection':'ares.search-metadata/1','domain':'parser',
    'kind':'component','id':'fixture-clock','title':'Synthetic metadata',
    'description':'Fixture','tags':['fixture']}).decode()
QUERY='source synthetic.audit format key-value field name'
HTTPS=http.client.HTTPSConnection

@contextmanager
def guarded_embedding(wire,key,*,real=False):
    """Block every other destination/body/third connection before wire handoff."""
    started=[]
    response={'model':'qwen3-embedding-4b','usage':{'prompt_tokens':5,'total_tokens':5},
              'data':[{'index':0,'embedding':[3,4]+[0]*2558}]}
    class Reply:
        status,length=200,None
        def __init__(self):self.read1=io.BytesIO(json.dumps(response).encode()).read
        def close(self):pass
    class FakeSock:
        def fileno(self):return 7
        def settimeout(self,_):pass
        def shutdown(self,_):pass
    class Guard(HTTPS):
        def __init__(self,host,port=None,timeout=None):
            if host!='api.neuraldeep.ru' or port not in (None,443) or len(started)>=2:
                raise RuntimeError('synthetic_egress_denied')
            started.append(len(started));self.ordinal=started[-1]
            super().__init__(host,port=port,timeout=timeout)
        def connect(self):
            if real:super().connect()
            else:self.sock=FakeSock()
        def request(self,method,path,body=None,headers=None,**kwargs):
            expect={'model':'qwen3-embedding-4b','input':[(DOCUMENT,QUERY)[self.ordinal]]}
            if (method,path,body,headers)!=( 'POST','/v1/embeddings',canonical_json(expect),
                    {'Authorization':'Bearer '+key.decode(),'Content-Type':'application/json','Accept':'application/json'}) or len(wire)!=self.ordinal:
                raise RuntimeError('synthetic_egress_denied')
            wire.append(expect)
            if real:return super().request(method,path,body,headers,**kwargs)
        def getresponse(self):return super().getresponse() if real else Reply()
        def close(self):
            if real:super().close()
            else:self.sock=None
    with patch('ares_core.knowledge_search.http',SimpleNamespace(client=SimpleNamespace(HTTPSConnection=Guard))):yield started

@unittest.skipUnless(DSN and runtime_binary(),'actual PostgreSQL and Rust required')
class PGEmbeddingTests(unittest.TestCase):
    def test_scoped_app_role_empty_and_index_query_actual_pg_receipts(self):
        self.run_fixture(b"pg-chat-fixture-key",b"pg-embedding-fixture-key",real=False)

    def run_fixture(self,chat_key,embedding_key,*,real):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import make_conninfo
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission');f.setUp();self.addCleanup(f.doCleanups)
        schema=f.schema;ks='kemb_'+uuid4().hex;role='emb_app_'+uuid4().hex;kr='kemb_app_'+uuid4().hex
        admin=psycopg.connect(DSN,autocommit=True);self.addCleanup(admin.close)
        migrate_knowledge_postgres(DSN,schema=ks)
        def grant_role(name):
            password=secrets.token_hex(16)
            admin.execute(sql.SQL('CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD {}').format(sql.Identifier(name),sql.Literal(password)))
            return make_conninfo(DSN,user=name,password=password)
        app=grant_role(role);kapp=grant_role(kr)
        def cleanup():
            admin.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(ks)))
            admin.execute(sql.SQL('DROP OWNED BY {}').format(sql.Identifier(role)))
            admin.execute(sql.SQL('DROP OWNED BY {}').format(sql.Identifier(kr)))
            admin.execute(sql.SQL('DROP ROLE {},{}').format(sql.Identifier(role),sql.Identifier(kr)))
        self.addCleanup(cleanup)
        for sch,name in ((schema,role),(ks,kr)):
            admin.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(sql.Identifier(sch),sql.Identifier(name)))
        for table in TABLES:
            perms=['SELECT']
            if table in INSERTS:perms.append('INSERT')
            if table in DELETES:perms.append('DELETE')
            admin.execute(sql.SQL('GRANT {} ON TABLE {}.{} TO {}').format(sql.SQL(','.join(perms)),sql.Identifier(schema),sql.Identifier(table),sql.Identifier(role)))
            if table in UPDATES:admin.execute(sql.SQL('GRANT UPDATE ({}) ON TABLE {}.{} TO {}').format(sql.SQL(',').join(map(sql.Identifier,UPDATES[table])),sql.Identifier(schema),sql.Identifier(table),sql.Identifier(role)))
        admin.execute(sql.SQL('GRANT USAGE ON SEQUENCE {}.{} TO {}').format(sql.Identifier(schema),sql.Identifier(SEQUENCE),sql.Identifier(role)))
        admin.execute(sql.SQL('GRANT SELECT ON ALL TABLES IN SCHEMA {} TO {}').format(sql.Identifier(ks),sql.Identifier(kr)))
        with PostgreSQLStateStore(app,schema=schema) as store:
            d=configure(f.root,store,**f.kw)
            _,_,q=verify_binding(f.root,store)
            reg=PostgreSQLKnowledgeRegistry(DSN,schema=ks,gate=gate)
            kb={'format':'ares.stand.k01-backend/1','scope':q.scope,'source':q.source,'operator_id':q.operator,'schema':ks,'binding_id':uid()}
            reg._stand_binding(kb,create=True);owner=reg.session(q.scope,'owner-fixture',roles=('owner',),domain='parser')
            expiry=f.f.policy['expires_at_epoch'];chat_provision(f.root,store,chat_key,timeout=5,expires_at_epoch=expiry,max_provider_handoffs=2,authorize=True)
            wire=[]
            with patch('ares_core.stand_pg_compose.dsn',return_value=kapp),patch('ares_core.stand_pg_compose.SCHEMA',ks),guarded_embedding(wire,embedding_key,real=real) as started:
                args={'expires_at_epoch':expiry,'timeout_seconds':15 if real else 3,'lease_seconds':55,'authorize':True}
                got=provision(f.root,store,embedding_key,**args);self.assertEqual(got['catalog_through'],0);self.assertEqual(started,[]);self.assertEqual(got['request_shape'],'neuraldeep-documented-minimal-v1');self.assertEqual(got['model_revision'],'neuraldeep-minimal-2560-v2');self.assertEqual(policy(q,d)['format'],FORMAT)
                self.assertEqual(got,provision(f.root,store,embedding_key,**args));self.assertEqual(index_tick(f.root,store,Event()),0);self.assertEqual(started,[])
                c=owner.stage(kind='component',id='fixture-clock',version='1.0.0',title='Synthetic metadata',description='Fixture',tags=('fixture',),content={'type':'timestamp','private':'BODY_ONLY_NEVER_SEND'},operation_id=uid());owner.publish(c,operation_id=uid())
                through=index_tick(f.root,store,Event());self.assertEqual(through,1);self.assertEqual(index_tick(f.root,store,Event(),through),through);self.assertEqual(len(wire),1)
                f.send(b'name=PRIVATE_RAW');scan_once(f.root,store);claim=q.claim(uid(),lease_seconds=45,authorize=True)
                v=for_claim(f.root,store,q,'name=PRIVATE_RAW',claim)
                try:self.assertTrue(v.dispatch(uid(),current=lambda:True,until=timestamp(datetime.now(timezone.utc)+timedelta(seconds=30))))
                finally:v.close()
                self.assertEqual(started,[0,1]);self.assertEqual(len(wire),2);self.assertTrue(all(set(x)=={'model','input'} for x in wire));self.assertNotIn('PRIVATE_RAW',json.dumps(wire));self.assertNotIn('BODY_ONLY_NEVER_SEND',json.dumps(wire))
            with q.session._native_occurrence_atomic() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM k08_grant_v1 WHERE receipt IS NOT NULL').fetchone()[0],2)
                self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='settled'").fetchone()[0],2)
                self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_rate_permit').fetchone()[0],2)
                for table in ('k08_grant_v1','p4_embedding_policy','f04_call','provider_egress_rate_permit'):
                    self.assertNotIn('PRIVATE_RAW',str(db.execute('SELECT * FROM '+table).fetchall()));self.assertNotIn(embedding_key.decode(),str(db.execute('SELECT * FROM '+table).fetchall()));self.assertNotIn(chat_key.decode(),str(db.execute('SELECT * FROM '+table).fetchall()))
            with psycopg.connect(app,autocommit=True) as db:
                self.assertFalse(db.execute('SELECT has_schema_privilege(current_user,%s,\'CREATE\')',(schema,)).fetchone()[0])
                with self.assertRaises(psycopg.Error):db.execute(sql.SQL('DELETE FROM {}.k08_grant_v1').format(sql.Identifier(schema)))
            self.assertEqual(f.local_business_counts(),(0,0,0,0));self.assertFalse((f.root/DIR/'material.db').exists())

    def test_legacy_policy_readback_but_no_dispatch_or_silent_reprovision(self):
        from ares_core.postgres_live_https import current_route
        from ares_core.state import StateError
        from ares_core.stand_embedding_auto import DIMENSIONS,CONTEXT
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission');self.addCleanup(f.doCleanups);f.setUp();d=configure(f.root,f.store,**f.kw);expiry=f.f.policy['expires_at_epoch']
        chat_provision(f.root,f.store,b'pg-chat-fixture-key',timeout=5,expires_at_epoch=expiry,max_provider_handoffs=2,authorize=True);_,q,gate_,chat,_,_=current_route(f.root,f.store)
        legacy={'format':LEGACY_FORMAT,**{k:d[k] for k in ('scope','source','operator_id','runtime_stream_id','binding_id')},'k01_binding':{'format':'ares.stand.k01-backend/1','scope':q.scope,'source':q.source,'operator_id':q.operator,'schema':'fixture_k01','binding_id':uid()},'account_id':uid(),'secret_version':uid(),'endpoint':'https://api.neuraldeep.ru/v1/embeddings','model':'qwen3-embedding-4b','model_revision':'neuraldeep-advertised-2560-v1','dimensions':DIMENSIONS,'timeout_seconds':5,'reserve_input_tokens':CONTEXT,'included_plan_authorized':True,'input_price_per_million':'0','currency':'USD','lease_seconds':55,'expires_at_ms':expiry*1000,'chat_policy_digest':content_digest(chat),'group_account_id':chat['account_id']}
        with q.session._native_occurrence_atomic() as db:db.execute('INSERT INTO p4_embedding_policy VALUES(%s,%s,%s,%s,%s,%s)',(*q.key,canonical_json(legacy).decode(),content_digest(legacy)))
        old=f.root/'embedding-pg';old.mkdir(mode=0o700);marker=old/'old-cache-sentinel';marker.write_bytes(b'old profile local fixture')
        self.assertEqual(policy(q,d),legacy)
        with patch('ares_core.knowledge_search.http.client.HTTPSConnection',side_effect=AssertionError('no external request')) as http:
            with self.assertRaisesRegex(StateError,'embedding_legacy_profile_requires_migration'):active_policy(q,d)
            with self.assertRaisesRegex(StateError,'embedding_legacy_profile_requires_migration'):index_tick(f.root,f.store,Event())
            with self.assertRaisesRegex(StateError,'embedding_legacy_profile_requires_migration'):for_claim(f.root,f.store,q,'private fixture',{'claim_id':uid()})
            with self.assertRaisesRegex(StateError,'embedding_legacy_profile_requires_migration'):provision(f.root,f.store,b'pg-embedding-fixture-key',expires_at_epoch=expiry,timeout_seconds=5,lease_seconds=55,authorize=True)
            http.assert_not_called()
        self.assertEqual(policy(q,d),legacy);self.assertEqual(marker.read_bytes(),b'old profile local fixture');self.assertFalse((f.root/DIR).exists())
