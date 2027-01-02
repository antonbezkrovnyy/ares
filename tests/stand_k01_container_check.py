"""Actual isolated app-role publication/restart proof for the persistent K01 stand."""
import asyncio
import json
import os
from pathlib import Path
import sys
from uuid import uuid4

import psycopg
from ares_core.contracts import canonical_json
from ares_core.knowledge_registry import PostgreSQLKnowledgeRegistry
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_knowledge_backend import DSN_ENV
from ares_core import stand_pg_compose as pg
from ares_core.stand_research import StandResearch
import test_stand_research as reference


def uid():return str(uuid4())


def denied(statement):
    try:
        with psycopg.connect(pg.dsn('app')) as db:db.execute(statement)
    except psycopg.errors.InsufficientPrivilege:return
    raise RuntimeError('k01.app_privilege_not_denied')


def publish():
    denied('CREATE TABLE ares_knowledge.forbidden(x INT)')
    denied('UPDATE ares_knowledge.k01_stand_binding SET body=body')
    denied('DELETE FROM ares_knowledge.k01_evidence')
    denied('UPDATE ares_knowledge.k01_heads SET entity_id=entity_id')
    with reference.peer() as server,RuntimeStand.open(pg.ROOT) as stand,StandResearch(stand) as svc:
        assert isinstance(svc.registry,PostgreSQLKnowledgeRegistry)
        initial,unknown,raw,old,_=reference.prepare(stand,svc);cid=initial['case_id']
        r=asyncio.run(svc.run(cid,reference.route(server),authorize_route=True))
        assert r['task_state']=='SUCCEEDED' and len(server.calls)==4 and not server.errors
        release=svc.publish_parser(cid)['parser_release'];releases=reference.descendants(stand,svc,cid,release)
        new=svc.assemble(cid,releases)['bundle']['pin'];svc.activate(cid,old['bundle_id'],uid())
        out=svc.replay(cid,new['bundle_id'],uid());assert (out['observation_id'],out['attempt'],out['outcome'])==(unknown['observation_id'],2,'complete')
        assert out['feedback']['status']=='resolved' and stand.ingest(uid(),0,raw)['outcome']=='complete' and len(server.calls)==4
        assert not (pg.ROOT/'research'/'knowledge.db').exists()
        return {'case_id':cid,'releases':releases,'active':new,'highwater':svc.reader.snapshot()}


def verify(before):
    with RuntimeStand.open(pg.ROOT) as stand,StandResearch(stand,existing_knowledge=True) as svc:
        assert svc.status(before['case_id'])['feedback']['status']=='resolved' and stand.active_pin()==before['active']
        assert svc.reader.snapshot()==before['highwater'] and all(svc.reader.read(r)['ref']==r for r in before['releases'])
        assert not (pg.ROOT/'research'/'knowledge.db').exists()


def main():
    assert not Path('/run/k01/admin').exists() and not Path('/run/k01/migrate').exists()
    os.environ[DSN_ENV]=pg.dsn('app')
    if sys.argv[1:]==['publish']:
        print(canonical_json(publish()).decode())
    else:
        assert len(sys.argv)==2
        verify(json.loads(sys.argv[1]))
        print('PG-backed knowledge, runtime replay and exact refs survived database/container restart.')


if __name__=='__main__':main()
