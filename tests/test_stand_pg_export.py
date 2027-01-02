"""Actual PostgreSQL read-only rule export; synthetic native + fake TLS only."""
import io,os,stat,unittest,contextlib
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock
from private_pg_dns import private_pg_dns
from uuid import uuid4
from ares_core.contracts import canonical_json,content_digest,digest_bytes,load_json
from ares_core.f07_pilot import runtime_binary
from ares_core.postgres import PostgreSQLStateStore
from ares_core.postgres_control_binding import configure,verify_binding
from ares_core.postgres_f07_bridge import scan_once
from ares_core.postgres_live_https import provision,run_claim
from ares_core.postgres_overlay_registry import PostgreSQLProvisionalPublisher
from ares_core.knowledge_registry import PostgreSQLKnowledgeRegistry,migrate_knowledge_postgres
from ares_core.stand_pg_export import export,_read_snapshot
from ares_core.state import StateError
import test_postgres_occurrence_control as fixture
import test_postgres_live_https as peer_fixture
DSN=os.environ.get('ARES_TEST_POSTGRES_DSN')
uid=lambda:str(uuid4())

@unittest.skipUnless(DSN and runtime_binary(),'actual PostgreSQL and native Rust required')
class PGExportTests(unittest.TestCase):
    def test_exact_owner_snapshot_rules_and_proof_no_raw_read_or_write(self):
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import make_conninfo
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission');self.addCleanup(f.doCleanups);f.setUp();configure(f.root,f.store,**f.kw)
        raw=canonical_json({'kind':'export-fixture','sensor':'isolated-private-sample','reading':17}).decode();f.send(raw.encode());scan_once(f.root,f.store)
        provision(f.root,f.store,b'pg-fixture-key',timeout=5,expires_at_epoch=f.f.policy['expires_at_epoch'],max_provider_handoffs=16,authorize=True)
        _,_,q=verify_binding(f.root,f.store);claim=q.claim(uid(),lease_seconds=55,authorize=True);posts=[];helper=peer_fixture.PGLiveHTTPSTests('test_actual_parser_stages_without_sqlite_control_or_raw_persistence')
        budget={'model_calls':8,'tool_calls':16,'max_steps':16,'max_input_tokens':65536,'max_output_tokens':2048,'context_results':16,'context_evidence':32,'max_corrections':1,'lease_seconds':55}
        with mock.patch('ares_core.provider_https_transport.http.client.HTTPSConnection',side_effect=helper.peer(raw,'qwen4-unlim-xl',q.source,posts,max_output=2048)),mock.patch('socket.socket',side_effect=AssertionError('no external socket')),private_pg_dns(DSN):
            candidate=run_claim(f.root,f.store,claim,budget,authorize=True)
        self.assertEqual(len(posts),5);publisher=PostgreSQLProvisionalPublisher(q);published=publisher.publish(f.root,f.store,claim['observation'],uid(),runtime=runtime_binary(),authorize=True);self.assertEqual(published['state'],'provisional_published');publisher.export(f.root,authorize=True)
        # Independent synthetic K01 release fixture. Generic body/evidence can
        # contain private content; exporter must never read or export either.
        ks='export_k01_'+uuid4().hex;migrate_knowledge_postgres(DSN,schema=ks)
        def cleanup():
            with psycopg.connect(DSN,autocommit=True) as db:db.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(ks)))
        self.addCleanup(cleanup)
        def gate(context):return {'passed':True,'validator':'synthetic-fixture/1','policy':'synthetic-fixture/1','checks':dict.fromkeys(('positive','negative','boundary','regression'),True)}
        reg=PostgreSQLKnowledgeRegistry(DSN,schema=ks,gate=gate);self.addCleanup(reg.close)
        binding={'format':'ares.stand.k01-backend/1','scope':q.scope,'source':q.source,'operator_id':q.operator,'schema':ks,'binding_id':uid()};reg._stand_binding(binding,create=True);owner=reg.session(q.scope,q.operator,roles=('owner',),domain='parser')
        c=owner.stage(kind='component',id='private-component',version='1.0.0',title='Synthetic metadata',description='Fixture',tags=[],content={'opaque':'DO_NOT_EXPORT_GENERIC_BODY'},operation_id=uid());owner.publish(c,operation_id=uid())
        e=owner.record_evidence('fixture-control',kind='controls',content={'suite':['DO_NOT_EXPORT_CONTROL_BODY']},operation_id=uid())
        rule={'format':'ares.parser/1.0.0','id':'public-rule','source':q.source,'version':'1.0.0','capture_schema':'1.0.0','codec':'json-object','max_bytes':4096,'discriminators':{'kind':'public-event'},'captures':[{'name':'sensor','key':'sensor','required':True}]}
        r=owner.stage(kind='rule',id=rule['id'],version=rule['version'],title='Synthetic rule',description='Fixture',tags=[],content=rule,evidence=(e,),operation_id=uid());owner.publish(r,operation_id=uid())
        directory=Path(self.enterContext(TemporaryDirectory()));args={'max_candidates':10,'max_k01_releases':10,'max_total_bytes':8*1024*1024,'authorize':True}
        readonly=make_conninfo(DSN,options='-c default_transaction_read_only=on')
        with PostgreSQLStateStore(readonly,schema=f.schema) as readstore:
            with _read_snapshot(readstore) as snapshot:
                before_count=snapshot.execute('SELECT count(*) FROM f02_history').fetchone()[0]
                with PostgreSQLStateStore(make_conninfo(DSN,options='-c statement_timeout=2000'),schema=f.schema) as concurrent:
                    concurrent.session(q.scope,q.operator).create_task(uid(),owner_domain='parser',kind='synthetic-export-concurrent',operation_id=uid())
                self.assertEqual(snapshot.execute('SELECT count(*) FROM f02_history').fetchone()[0],before_count)
            kr=PostgreSQLKnowledgeRegistry(readonly,schema=ks);self.addCleanup(kr.close)
            with mock.patch('sqlite3.connect',side_effect=AssertionError('no local db read')),mock.patch('ares_core.postgres_control_binding.now',return_value=f.f.policy['expires_at_epoch']+1),mock.patch('ares_core.knowledge_registry.KnowledgeSession.read_evidence',side_effect=AssertionError('no evidence body read')):
                x=export(f.root,readstore,directory,k01_registry=kr,**args);self.assertEqual(x,export(f.root,readstore,directory,k01_registry=kr,**args))
                self.assertEqual(x['candidate_count'],1);self.assertEqual(x['k01_release_count'],2)
                manifest=load_json((directory/x['manifest_file']).read_bytes());self.assertEqual(content_digest({k:v for k,v in manifest.items() if k!='export_id'}),x['export_id']);self.assertFalse(manifest['raw_samples_included']);self.assertFalse(manifest['exchange_authority']);self.assertFalse(manifest['import_authority']);self.assertEqual(manifest['pg']['overlay']['pin'],published['pin']);self.assertEqual(manifest['k01']['typed_rule_bodies'],1)
                exported={}
                for obj in manifest['objects']:
                    file=directory/obj['file'];data=file.read_bytes();self.assertEqual(digest_bytes(data),obj['sha256']);self.assertEqual(len(data),obj['bytes']);self.assertEqual(stat.S_IMODE(file.stat().st_mode),0o600);exported[obj['kind']]=load_json(data)
                    for forbidden in ('isolated-private-sample','DO_NOT_EXPORT_GENERIC_BODY','DO_NOT_EXPORT_CONTROL_BODY','pg-fixture-key','Only one occurrence is available.'):self.assertNotIn(forbidden.encode(),data)
                self.assertEqual(exported['parser-candidate']['candidate_receipt_digest'],content_digest(candidate));self.assertEqual(exported['parser-candidate']['stage'],'provisional_published');self.assertFalse(exported['parser-candidate']['capture_semantics_verified']);self.assertEqual(exported['k01-released-rule']['rule'],rule);self.assertTrue(exported['k01-released-asset-ref']['body_omitted'])
                before=set(directory.iterdir())
                with self.assertRaises(StateError):export(f.root,readstore,directory,**{**args,'authorize':False})
                with self.assertRaises(StateError):export(f.root,readstore,directory,**{**args,'max_total_bytes':1})
                self.assertEqual(set(directory.iterdir()),before)
                # Existing content-addressed file is never silently overwritten.
                target=directory/manifest['objects'][0]['file'];target.write_bytes(b'conflict')
                with self.assertRaises(StateError):export(f.root,readstore,directory,k01_registry=kr,**args)
                self.assertEqual(target.read_bytes(),b'conflict')
            self.assertEqual(f.local_business_counts(),(0,0,0,0))

    def test_cli_actual_restricted_role_empty_owner_export(self):
        import psycopg,secrets
        from psycopg import sql
        from psycopg.conninfo import make_conninfo
        from ares_core import stand_pg_occurrence_compose as pg,stand_pg_export as cli
        f=fixture.P2Postgres('test_actual_lexical_material_prepares_real_domain_and_pg_admission');self.addCleanup(f.doCleanups);f.setUp();configure(f.root,f.store,**f.kw)
        role='ares_export_app_'+uuid4().hex;password=secrets.token_hex(32)
        with psycopg.connect(DSN,autocommit=True) as db:
            database=db.execute('SELECT current_database()').fetchone()[0]
            ident=sql.Identifier(role);schema=sql.Identifier(f.schema)
            db.execute(sql.SQL('CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD {}').format(ident,sql.Literal(password)))
            db.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(schema,ident))
            for table in pg.TABLES:
                ref=sql.Identifier(f.schema,table)
                db.execute(sql.SQL('GRANT SELECT ON TABLE {} TO {}').format(ref,ident))
                if table in pg.INSERTS:db.execute(sql.SQL('GRANT INSERT ON TABLE {} TO {}').format(ref,ident))
                if table in pg.DELETES:db.execute(sql.SQL('GRANT DELETE ON TABLE {} TO {}').format(ref,ident))
                if table in pg.UPDATES:db.execute(sql.SQL('GRANT UPDATE ({}) ON TABLE {} TO {}').format(sql.SQL(',').join(sql.Identifier(c) for c in pg.UPDATES[table]),ref,ident))
            db.execute(sql.SQL('GRANT USAGE ON SEQUENCE {} TO {}').format(sql.Identifier(f.schema,pg.SEQUENCE),ident))
        def cleanup():
            with psycopg.connect(DSN,autocommit=True) as db:
                db.execute(sql.SQL('DROP OWNED BY {}').format(sql.Identifier(role)));db.execute(sql.SQL('DROP ROLE {}').format(sql.Identifier(role)))
        self.addCleanup(cleanup)
        app=make_conninfo(DSN,user=role,password=password);directory=Path(self.enterContext(TemporaryDirectory()))
        with mock.patch.object(pg,'SCHEMA',f.schema),mock.patch.object(pg,'ROLES',{**pg.ROLES,'app':role}),mock.patch.object(pg,'DB',database),mock.patch.object(pg,'dsn',lambda _:app),mock.patch('sqlite3.connect',side_effect=AssertionError('no local db read')),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(['--root',str(f.root),'--output-dir',str(directory),'--max-candidates','1','--max-k01-releases','1','--max-total-bytes','65536','--approve-local-export']),0,out.getvalue())
            result=load_json(out.getvalue());self.assertEqual(result['objects'],0);self.assertEqual(result['candidate_count'],0);self.assertNotIn(password,out.getvalue())
            manifest=load_json((directory/result['manifest_file']).read_bytes());self.assertIsNone(manifest['pg']['overlay']);self.assertEqual(manifest['objects'],[])
