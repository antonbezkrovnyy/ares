"""Actual restricted PostgreSQL K08/F04 and K01 metadata; fake HTTPS only."""
import os,io,json,secrets,unittest,time
from pathlib import Path
from unittest.mock import patch
from threading import Event
from uuid import uuid4
from datetime import datetime,timezone,timedelta
from ares_core.f07_pilot import runtime_binary
from ares_core.postgres import PostgreSQLStateStore
from ares_core.postgres_control_binding import configure,verify_binding
from ares_core.postgres_live_https import provision as chat_provision
from ares_core.postgres_live_embedding import provision,for_claim,index_tick
from ares_core.postgres_f07_bridge import scan_once
from ares_core.knowledge_registry import PostgreSQLKnowledgeRegistry,migrate_knowledge_postgres
from ares_core.stand_pg_occurrence_compose import TABLES,INSERTS,UPDATES,DELETES,SEQUENCE
from ares_core._f04 import timestamp
from test_embedding_gateway import gate
import test_postgres_occurrence_control as fixture
DSN=os.environ.get('ARES_TEST_POSTGRES_DSN')
uid=lambda:str(uuid4())
@unittest.skipUnless(DSN and runtime_binary(),'actual PostgreSQL and Rust required')
class PGEmbeddingParserTests(unittest.TestCase):
    def test_installed_parser_semantic_tool_actual_pg_embedding(self):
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
            def synthetic_gate(context):
                ok=context['candidate']['content'].get('discriminators')=={'kind':'BODY_ONLY_NEVER_SEND'}
                return {'passed':ok,'validator':'test/1','policy':'test/1','checks':dict.fromkeys(('positive','negative','boundary','regression'),ok)}
            reg=PostgreSQLKnowledgeRegistry(DSN,schema=ks,gate=synthetic_gate)
            kb={'format':'ares.stand.k01-backend/1','scope':q.scope,'source':q.source,'operator_id':q.operator,'schema':ks,'binding_id':uid()}
            reg._stand_binding(kb,create=True);owner=reg.session(q.scope,'owner-fixture',roles=('owner',),domain='parser')
            expiry=f.f.policy['expires_at_epoch'];chat_provision(f.root,store,b'pg-chat-fixture-key',timeout=5,expires_at_epoch=expiry,max_provider_handoffs=16,authorize=True)
            with patch('ares_core.stand_pg_compose.dsn',return_value=kapp),patch('ares_core.stand_pg_compose.SCHEMA',ks),patch('ares_core.knowledge_search.http.client.HTTPSConnection') as http:
                args={'expires_at_epoch':expiry,'timeout_seconds':3,'lease_seconds':55,'authorize':True}
                got=provision(f.root,store,b'pg-embedding-fixture-key',**args);self.assertEqual(got['catalog_through'],0);self.assertFalse(http.called)
                self.assertEqual(got,provision(f.root,store,b'pg-embedding-fixture-key',**args));self.assertEqual(index_tick(f.root,store,Event()),0);self.assertFalse(http.called)
                controls=owner.record_evidence('fixture-clock-controls',kind='controls',content={'suite':['positive','negative','boundary']},operation_id=uid())
                c=owner.stage(kind='rule',id='fixture-clock',version='1.0.0',title='Synthetic metadata',description='Fixture',tags=('fixture',),content={'format':'ares.parser/1.0.0','id':'fixture-clock','source':q.source,'version':'1.0.0','capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':'BODY_ONLY_NEVER_SEND'},'captures':[{'name':'sensor','key':'sensor','required':True}]},evidence=(controls,),operation_id=uid());owner.publish(c,operation_id=uid())
                wire=[];response={'model':'qwen3-embedding-4b','usage':{'prompt_tokens':5,'total_tokens':5},'data':[{'index':0,'embedding':[3,4]+[0]*2558}]}
                class Reply:
                    status,length=200,None
                    def __init__(self):self.read1=io.BytesIO(json.dumps(response).encode()).read
                    def close(self):pass
                http.return_value.sock.fileno.return_value=7
                def post(method,path,body,headers):
                    self.assertEqual((method,path,headers['Authorization']),('POST','/v1/embeddings','Bearer pg-embedding-fixture-key'));wire.append(json.loads(body))
                http.return_value.request.side_effect=post;http.return_value.getresponse.side_effect=Reply
                through=index_tick(f.root,store,Event());self.assertEqual(through,1);self.assertEqual(index_tick(f.root,store,Event(),through),through);self.assertEqual(len(wire),1)
                from ares_core.contracts import canonical_json
                from ares_core.postgres_live_https import run_claim
                from test_postgres_live_https import PGLiveHTTPSTests
                raw=canonical_json({'kind':'semantic-parser-fixture','sensor':'PRIVATE_RAW','reading':17}).decode();f.send(raw.encode());scan_once(f.root,store);claim=q.claim(uid(),lease_seconds=45,authorize=True)
                posts=[];helper=PGLiveHTTPSTests('test_actual_parser_stages_without_sqlite_control_or_raw_persistence');chat_peer=helper.peer(raw,'qwen4-unlim-xl',q.source,posts,max_output=2048,semantic=True,chat_key='pg-chat-fixture-key')
                fake_embedding=http.return_value
                def both(host,port,**kw):
                    # Production embedding uses default verified HTTPS context;
                    # chat passes its own SSLContext. Both are mocked locally.
                    if 'context' not in kw:return fake_embedding
                    return chat_peer(host,port,**kw)
                http.side_effect=both
                budget={'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':45}
                receipt=run_claim(f.root,store,claim,budget,authorize=True,semantic_factory=for_claim)
                self.assertEqual(len(posts),6);self.assertTrue(receipt['proof']['passed']);self.assertTrue(any(x['tool']=='parser.search' and x['status']=='success' for x in receipt['trace']['tools']))
                self.assertEqual(len(wire),2);self.assertTrue(all(set(x)=={'model','input'} for x in wire));self.assertNotIn('PRIVATE_RAW',json.dumps(wire));self.assertNotIn('BODY_ONLY_NEVER_SEND',json.dumps(wire))
            with q.session._native_occurrence_atomic() as db:
                self.assertEqual(db.execute('SELECT count(*) FROM k08_grant_v1 WHERE receipt IS NOT NULL').fetchone()[0],2)
                self.assertEqual(db.execute("SELECT count(*) FROM f04_call WHERE state='settled'").fetchone()[0],8)
                self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_rate_permit').fetchone()[0],2);self.assertEqual(db.execute('SELECT count(*) FROM provider_egress_handoff').fetchone()[0],6)
                for table in ('k08_grant_v1','p4_embedding_policy','f04_call','provider_egress_rate_permit'):
                    self.assertNotIn('PRIVATE_RAW',str(db.execute('SELECT * FROM '+table).fetchall()));self.assertNotIn('pg-embedding-fixture-key',str(db.execute('SELECT * FROM '+table).fetchall()))
            with psycopg.connect(app,autocommit=True) as db:
                self.assertFalse(db.execute('SELECT has_schema_privilege(current_user,%s,\'CREATE\')',(schema,)).fetchone()[0])
                with self.assertRaises(psycopg.Error):db.execute(sql.SQL('DELETE FROM {}.k08_grant_v1').format(sql.Identifier(schema)))
            self.assertEqual(f.local_business_counts(),(0,0,0,0));self.assertFalse((f.root/'embedding-pg-v2'/'material.db').exists())
