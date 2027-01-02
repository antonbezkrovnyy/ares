"""Explicit disposable PostgreSQL restricted-role proof (not default discovery).

The CI setup service invokes only tampered ACL checks; local invocation uses
a separately provisioned disposable PostgreSQL server and actual Rust binary.
Never run this harness on a real or pre-populated installation.
"""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import psycopg
from psycopg import sql
from ares_core import stand_pg_compose as pg
from ares_core.domains import SOURCE
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_knowledge_backend import DSN_ENV


def tampered_acl_checks(test):
    # Fresh disposable scope only; refuse any pre-existing knowledge material.
    pg.verify_app()
    with psycopg.connect(pg.dsn('app')) as db:
        for table in pg.INSERT_TABLES:
            if table!='k01_stand_binding':
                test.assertEqual(db.execute(sql.SQL('SELECT count(*) FROM {}').format(
                    sql.Identifier(pg.SCHEMA,table))).fetchone()[0],0)
        test.assertLessEqual(db.execute('SELECT count(*) FROM ares_knowledge.k01_stand_binding').fetchone()[0],1)
    # Detect tampering before setup can rewrite ACLs. Revoke only our test grant.
    alterations=(
        ('UPDATE (body)','k01_stand_binding',''),
        ('UPDATE (entity_id)','k01_heads',''),
        ('INSERT (version)','k01_migrations',''),
        ('SELECT (body)','k01_stand_binding',' WITH GRANT OPTION'),
    )
    for privilege,table,option in alterations:
        with psycopg.connect(pg.dsn('migrate')) as db:
            db.execute(f'GRANT {privilege} ON ares_knowledge.{table} TO ares_k01_app{option}')
        try:
            with test.assertRaisesRegex(pg.ComposeKnowledgeError,'app_column_grants'):
                pg.setup()
            with test.assertRaisesRegex(pg.ComposeKnowledgeError,'app_column_grants'):
                pg.verify_app()
        finally:
            with psycopg.connect(pg.dsn('migrate')) as db:
                db.execute(f'REVOKE {privilege} ON ares_knowledge.{table} FROM ares_k01_app')
    pg.verify_app()


class ActualRoleSetupTests(unittest.TestCase):
    def test_restricted_full_publication_and_reopen(self):
        from stand_k01_container_check import publish,verify
        import psycopg
        port=int(os.environ['ARES_TEST_K01_COMPOSE_PORT'])
        secrets=Path(os.environ['ARES_TEST_K01_COMPOSE_SECRET_DIR'])
        with tempfile.TemporaryDirectory() as td,patch.object(pg,'ROOT',Path(td)/'stand'), \
             patch.object(pg,'HOST',os.environ['ARES_TEST_K01_COMPOSE_SOCKET']), \
             patch.object(pg,'PORT',port),patch.object(pg,'SECRET_DIR',secrets), \
             patch.dict(os.environ,{},clear=False):
            os.environ.pop(DSN_ENV,None)
            # Exact production SQL, but connected to the dedicated local test
            # cluster over its private socket, with files in a private directory.
            self.assertEqual(pg.setup(),{'migration':'verified','app_role':'verified'})
            self.assertEqual(pg.setup(),{'migration':'verified','app_role':'verified'})
            tampered_acl_checks(self)
            self.assertEqual(pg.setup(),{'migration':'verified','app_role':'verified'})
            with RuntimeStand.create(pg.ROOT,SOURCE,demo_profile=True):pass
            self.assertEqual(pg.research(['preflight'])['state'],'fresh')
            self.assertEqual(pg.research(['configure'])['state'],'active')
            self.assertEqual(pg.research(['verify'])['published_highwater'],0)
            receipt=publish()
            self.assertEqual(len(receipt['releases']),3)
            self.assertGreater(receipt['highwater'],0)
            self.assertEqual(pg.research(['verify'])['published_highwater'],receipt['highwater'])
            verify(receipt)
            self.assertFalse((pg.ROOT/'research'/'knowledge.db').exists())
            with psycopg.connect(pg.dsn('app')) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM ares_knowledge.k01_stand_binding').fetchone()[0],1)
                self.assertGreaterEqual(db.execute('SELECT count(*) FROM ares_knowledge.k01_releases').fetchone()[0],3)


if __name__=='__main__':
    if sys.argv[1:]==['--tampered-acl-only']:
        tampered_acl_checks(unittest.TestCase())
        print('Actual disposable PostgreSQL rejects tampered column grants and grant options.')
    else:
        if not (os.getenv('ARES_TEST_K01_COMPOSE_SOCKET') and
                os.getenv('ARES_TEST_K01_COMPOSE_SECRET_DIR') and runtime_binary()):
            raise SystemExit('Explicit disposable PostgreSQL and actual Rust required.')
        unittest.main()
