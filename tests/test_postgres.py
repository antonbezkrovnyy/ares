"""The existing F02–04 scenarios executed on real PostgreSQL (never a substitute DB).

Set ARES_TEST_POSTGRES_DSN for an isolated disposable test database role that
can create/drop schemas. Each test owns a unique generated schema and cleans it.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

from ares_core.postgres import PostgreSQLStateStore, migrate_postgres
from ares_core.state import StateError

import test_state
import test_integration_core
import test_integration_workflow
import test_gateway
import test_scheduler
import test_orchestration
import test_temporal_adapter

_DSN = os.environ.get('ARES_TEST_POSTGRES_DSN')


class _PostgresCase:
    module = None

    def setUp(self):
        if not _DSN:
            self.skipTest('ARES_TEST_POSTGRES_DSN is not configured')
        import psycopg
        from psycopg import sql
        self.pg_schema = 'ares_test_' + uuid4().hex

        def cleanup():
            with psycopg.connect(_DSN, autocommit=True) as con:
                con.execute(sql.SQL('DROP SCHEMA IF EXISTS {} CASCADE').format(sql.Identifier(self.pg_schema)))

        self.addCleanup(cleanup)
        migrate_postgres(_DSN, schema=self.pg_schema)
        # Original scenario code is unchanged. Its explicit independent connection
        # reopen exercises independent PostgreSQL connections to this test schema.
        self.enterContext(patch.object(self.module, 'SQLiteStateStore',
                                       lambda ignored_path, **kw: PostgreSQLStateStore(
                                           _DSN, schema=self.pg_schema, **kw)))
        super().setUp()


class PostgresF02(_PostgresCase, test_state.F02):
    module = test_state

    def test_fc05_process_exit_rolls_back_business_intent_and_outbox(self):
        task_id, op = test_state.uid(), test_state.uid()
        script = """import json,os,sys
from ares_core.postgres import PostgreSQLStateStore
schema,sc,p,task,op,mode=sys.argv[1:]
db=PostgreSQLStateStore(os.environ['ARES_TEST_POSTGRES_DSN'],schema=schema)
s=db.session(json.loads(sc),p)
with s.atomic():
    s.create_task(task,owner_domain='parser',kind='synthetic',operation_id=op)
    if mode == 'rollback':
        os._exit(23)
# The process dies after committing, but before returning a response.
os._exit(24)
"""
        argv = [sys.executable, '-c', script, self.pg_schema, json.dumps(self.scope),
                self.session.principal_id, task_id, op]
        aborted = subprocess.run([*argv, 'rollback'], timeout=15, check=False)
        self.assertEqual(aborted.returncode, 23)
        self.fails('state.not_found', self.session.get_task, task_id)
        self.assertEqual(self.session.list_outbox(), [])
        self.fails('state.not_found', self.session.operation_result, op)

        committed = subprocess.run([*argv, 'commit'], timeout=15, check=False)
        self.assertEqual(committed.returncode, 24)
        with PostgreSQLStateStore(_DSN, schema=self.pg_schema) as fresh:
            other = fresh.session(self.scope, self.session.principal_id)
            created = other.get_task(task_id)
            self.assertEqual(other.create_task(task_id, owner_domain='parser', kind='synthetic',
                                               operation_id=op), created)
            self.assertEqual(len(other.list_outbox()), 1)


    def test_pending_wire_outbox_is_bounded_skips_internal_and_denied(self):
        hidden = self.task()
        visible = self.run_task()
        tid = visible['task_id']
        self.session.save_checkpoint(tid, epoch=visible['current_epoch'], expected_revision=0,
                                     checkpoint={'program_position':'next'}, operation_id=test_state.uid())
        for row in self.session.list_outbox():
            if row['subject']['id'] == tid and row['envelope']:
                self.session.mark_outbox_published(row['event_id'])
        self.assertTrue(any(row['envelope'] is None for row in self.session.list_outbox(pending_only=True)))
        one = self.task()
        two = self.task()
        self.policy_blocks.add(('read', hidden['task_id']))
        first = self.session.list_wire_outbox(limit=1)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]['subject']['id'], one['task_id'])
        self.session.mark_outbox_published(first[0]['event_id'])
        second = self.session.list_wire_outbox(limit=1)
        self.assertEqual(second[0]['subject']['id'], two['task_id'])
        self.session.mark_outbox_published(second[0]['event_id'])
        self.assertEqual(self.session.list_wire_outbox(limit=1), [])
        self.fails('schema.invalid', self.session.list_wire_outbox, limit=0)

    def test_canonical_document_preserves_escaped_nul_and_unicode(self):
        task = self.run_task()
        effect_id, op = test_state.uid(), test_state.uid()
        request = {'purpose': 'synthetic\x00🙂'}
        effect = self.session.begin_effect(task['task_id'], effect_id,
                                           epoch=task['current_epoch'], operation_id=op,
                                           request=request)
        self.assertEqual(self.session.get_effect(effect_id), effect)
        self.assertEqual(self.session.operation_result(op)['request'], request)
        self.assertEqual(self.session.list_pending_effects(task['task_id'])[0]['request'], request)


class PostgresResearchDelivery(_PostgresCase, test_integration_core.ResearchDeliveryIntegration):
    module = test_integration_core


class PostgresBoundedWorkflow(_PostgresCase, test_integration_workflow.BoundedWorkflowIntegration):
    module = test_integration_workflow


class PostgresScheduler(_PostgresCase, test_scheduler.SchedulerTests):
    module = test_scheduler

    def test_process_exit_rolls_back_shared_f02_f04_transaction(self):
        from ares_core.scheduler import Scheduler
        from uuid import uuid4
        scope = self.h.session.scope
        principal = self.h.session.principal_id
        ident, attempt, op = (str(uuid4()) for _ in range(3))
        self.h.session.create_task(ident, owner_domain='parser', kind='synthetic', operation_id=str(uuid4()))
        ready = self.h.session.transition_task(ident, 'READY', expected_revision=1, operation_id=str(uuid4()))
        script = """import json,os,sys
from ares_core.postgres import PostgreSQLStateStore
from ares_core.scheduler import Scheduler
schema,scope,principal,task,attempt,op=sys.argv[1:]
db=PostgreSQLStateStore(os.environ['ARES_TEST_POSTGRES_DSN'],schema=schema)
s=db.session(json.loads(scope),principal)
scheduler=Scheduler(s,capacities={'crash_case':1})
with s.atomic():
    scheduler.start(task,attempt,expected_revision=2,operation_id=op,resource_class='crash_case')
    os._exit(23)
"""
        proc = subprocess.run([sys.executable, '-c', script, self.pg_schema, json.dumps(scope),
                               principal, ident, attempt, op], timeout=15, check=False)
        self.assertEqual(proc.returncode, 23)
        self.assertEqual(self.h.session.get_task(ident), ready)
        scheduler = Scheduler(self.h.session, capacities={'crash_case':1})
        admitted = scheduler.start(ident, attempt, expected_revision=2, operation_id=op,
                                   resource_class='crash_case')
        self.assertEqual(admitted['attempt_id'], attempt)
        self.assertEqual(scheduler.start(ident, attempt, expected_revision=2, operation_id=op,
                                         resource_class='crash_case'), admitted)


class PostgresGateway(_PostgresCase, test_gateway.GatewayTests):
    module = test_gateway


class PostgresWorkflow(_PostgresCase, test_orchestration.WorkflowTests):
    module = test_orchestration


class PostgresTemporalActivities(_PostgresCase, test_temporal_adapter.TemporalActivitiesTests):
    module = test_temporal_adapter


@unittest.skipUnless(_DSN, 'ARES_TEST_POSTGRES_DSN is not configured')
class PostgresMigrations(unittest.TestCase):
    def setUp(self):
        import psycopg
        from psycopg import sql
        self.schema = 'ares_test_' + uuid4().hex

        def cleanup():
            with psycopg.connect(_DSN, autocommit=True) as con:
                con.execute(sql.SQL('DROP SCHEMA IF EXISTS {} CASCADE').format(sql.Identifier(self.schema)))

        self.addCleanup(cleanup)

    def test_explicit_idempotent_migrations_and_reject_unknown_versions(self):
        import psycopg
        from psycopg import sql
        with self.assertRaises(StateError) as error:
            PostgreSQLStateStore(_DSN, schema=self.schema)
        self.assertEqual(error.exception.code, 'storage.migration_required')
        migrate_postgres(_DSN, schema=self.schema)
        migrate_postgres(_DSN, schema=self.schema)
        with PostgreSQLStateStore(_DSN, schema=self.schema):
            pass
        with psycopg.connect(_DSN, autocommit=True) as con:
            con.execute(sql.SQL("UPDATE {}.f02_migrations SET checksum='invalid' WHERE version=1")
                        .format(sql.Identifier(self.schema)))
        for action in (migrate_postgres, PostgreSQLStateStore):
            with self.assertRaises(StateError) as error:
                action(_DSN, schema=self.schema)
            self.assertEqual(error.exception.code, 'storage.migration_mismatch')


class PostgreSQLStatic(unittest.TestCase):
    def test_invalid_schema_is_rejected_without_connection(self):
        for name in ('public', 'x; DROP DATABASE foo', 'pg_catalog', 'information_schema', 'Ares'):
            with self.subTest(schema=name), self.assertRaises(StateError) as error:
                PostgreSQLStateStore('invalid', schema=name)
            self.assertEqual(error.exception.code, 'schema.invalid')

    def test_local_provisioning_manifest_matches_executed_components(self):
        from hashlib import sha256
        from ares_core import gateway, orchestration, scheduler, temporal_adapter, research_reconcile
        from ares_core.postgres import _PROVISIONING
        actual = {sha256(' '.join(ddl.split()).encode()).hexdigest()
                  for module in (gateway, orchestration, scheduler, temporal_adapter, research_reconcile)
                  for ddl in module._SCHEMA}
        self.assertEqual(actual, _PROVISIONING)


if __name__ == '__main__':
    unittest.main()
