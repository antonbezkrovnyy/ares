"""Private P2 PostgreSQL setup, fresh binding and metadata-only scanner."""
import argparse
import os
from pathlib import Path
import re
import signal
import stat
from threading import Event

from .contracts import canonical_json
from .postgres import migrate_postgres,PostgreSQLStateStore
from .postgres_control_binding import configure,verify_binding
from .postgres_f07_bridge import scan_once
from .postgres_occurrence_queue import require
from .state import StateError

ROOT=Path('/var/lib/ares')
SECRETS=Path('/run/pg-control')
HOST='pg-control-db'
DB='ares_control'
SCHEMA='ares_f02'
ROLES={k:'ares_control_'+k for k in ('admin','migrate','app')}
# Fixed least-privilege table grants; owner/source checks remain application-level.
INSERTS=('f02_history','f02_operations','f02_inbox','f02_outbox','f02_edges',
         'f04_operations','f04_capacity','f04_admission','f04_route','f04_limit','f04_call','f04_retired_call',
         'f04_projection','f04_delivery','f04_recheck','temporal_tick',
         'k06_cursors','k06_feedback','k06_occurrences','k06_work','k06_publications','k06_requirements',
         'k06_assemblies','k06_source_mode','p1_queue','p1_job','p1_receipt','p2_control_binding',
         'p2_ingress_cursor','p2_ingress_disposition','p2_claim_task',
         'provider_egress_account','provider_egress_policy','provider_egress_binding','provider_egress_handoff',
         'provider_egress_rate_permit','provider_https_approval','provider_downstream_https_approval',
         'p3_candidate','p3_overlay','p3_overlay_head','p3_publication','p3_export',
         'k08_grant_v1','p4_embedding_policy','pg_live_search_policy','p4_review_seed','p4_observed_evidence','p4_review_request','p4_review_route','p4_review_execution','p5_occurrence_recheck','p5_agent_trace','p5_norm_draft_request','p5_norm_draft_route','p5_norm_draft_execution','p6_tax_draft_request','p6_tax_draft_route','p6_tax_draft_execution','p7_chain_cache','p8_retirement_policy','p8_retirement_grant')
UPDATES={'f02_outbox':('published',),'f04_admission':('state',),'f04_route':('revision','body'),
         'f04_limit':('revision','body'),'f04_call':('state','reason','result'),
         'f04_projection':('body',),'temporal_tick':('state',),'k06_cursors':('seq',),
         'k06_occurrences':('resolution',),'p1_queue':('cursor','revoked'),
         'p1_job':('state','revision','body','digest','lease_until'),'p2_ingress_cursor':('sequence',),
         'provider_egress_account':('highwater_ms',),'provider_egress_policy':('revoked',),
         'p3_overlay_head':('generation','overlay_id','digest'),'p3_export':('state',),
         'k08_grant_v1':('active','opened','receipt','receipt_digest'),'pg_live_search_policy':('revoked',),'p4_review_route':('revoked',),'p4_review_execution':('state','body','digest'),'p5_norm_draft_route':('revoked',),'p5_norm_draft_execution':('state','body','digest','rule'),'p6_tax_draft_route':('revoked',),'p6_tax_draft_execution':('state','body','digest','rule'),'p8_retirement_policy':('scan_after',)}
DELETES=('f02_edges','provider_egress_rate_permit')
TABLES=('f02_migrations',*INSERTS)
SEQUENCE='f02_outbox_ordinal_seq'


def _secret(name):
    require(name in ROLES,'credential')
    fd=os.open(SECRETS/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o444 and st.st_size==65,'credential')
        value=f.read(66)
    require(re.fullmatch(rb'[a-f0-9]{64}\n',value) is not None,'credential')
    return value[:-1].decode()


def dsn(name):
    from psycopg.conninfo import make_conninfo
    return make_conninfo(host=HOST,port=5432,dbname=DB,user=ROLES[name],password=_secret(name),connect_timeout=8)


def _identity(conn,name):
    require(conn.execute('SELECT current_user,current_database()').fetchone()==(ROLES[name],DB),'db_identity')


def verify_app():
    import psycopg
    with psycopg.connect(dsn('app')) as c:
        _identity(c,'app')
        require(c.execute("SELECT has_database_privilege(current_user,current_database(),'CREATE'),has_schema_privilege(current_user,%s,'CREATE')",(SCHEMA,)).fetchone()==(False,False),'app_ddl')
        for table in TABLES:
            name=SCHEMA+'.'+table
            row=c.execute("SELECT has_table_privilege(current_user,%s,'SELECT'),has_table_privilege(current_user,%s,'INSERT'),has_table_privilege(current_user,%s,'UPDATE'),has_table_privilege(current_user,%s,'DELETE'),has_table_privilege(current_user,%s,'TRUNCATE')",(name,)*5).fetchone()
            require(row==(True,table in INSERTS,False,table in DELETES,False),'app_grants')
            cols=c.execute('SELECT attname FROM pg_attribute WHERE attrelid=to_regclass(%s) AND attnum>0 AND NOT attisdropped',(name,)).fetchall()
            for (col,) in cols:
                require(c.execute("SELECT has_column_privilege(current_user,%s,%s,'UPDATE')",(name,col)).fetchone()[0]==(col in UPDATES.get(table,())),'app_grants')
        require(c.execute("SELECT has_sequence_privilege(current_user,%s,'USAGE')",(SCHEMA+'.'+SEQUENCE,)).fetchone()[0],'app_grants')


def setup():
    import psycopg
    from psycopg import sql
    with psycopg.connect(dsn('admin')) as c:
        _identity(c,'admin')
        c.execute("SET LOCAL password_encryption TO 'scram-sha-256'")
        for name in ('migrate','app'):
            ident=sql.Identifier(ROLES[name])
            row=c.execute('SELECT rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls,rolinherit FROM pg_roles WHERE rolname=%s',(ROLES[name],)).fetchone()
            if row is None:
                c.execute(sql.SQL('CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD {}').format(ident,sql.Literal(_secret(name))))
            else:
                require(row==(True,False,False,False,False,False,False),'role_flags')
            require(c.execute('SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member WHERE r.rolname=%s',(ROLES[name],)).fetchone() is None,'role_membership')
        c.execute(sql.SQL('REVOKE ALL ON DATABASE {} FROM PUBLIC').format(sql.Identifier(DB)))
        c.execute('REVOKE ALL ON SCHEMA public FROM PUBLIC')
        c.execute(sql.SQL('GRANT CONNECT, CREATE ON DATABASE {} TO {}').format(sql.Identifier(DB),sql.Identifier(ROLES['migrate'])))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(DB),sql.Identifier(ROLES['app'])))
    migrate_postgres(dsn('migrate'),schema=SCHEMA)
    with psycopg.connect(dsn('migrate')) as c:
        _identity(c,'migrate')
        schema,app=sql.Identifier(SCHEMA),sql.Identifier(ROLES['app'])
        c.execute(sql.SQL('REVOKE ALL ON SCHEMA {} FROM PUBLIC').format(schema))
        c.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(schema,app))
        # Never grant UPDATE/DELETE on immutable history, manifests, policy
        # bindings, source mode or receipts. Repeated setup verifies readback.
        for table in TABLES:
            ref=sql.Identifier(SCHEMA,table)
            c.execute(sql.SQL('REVOKE ALL ON TABLE {} FROM PUBLIC').format(ref))
            c.execute(sql.SQL('GRANT SELECT ON TABLE {} TO {}').format(ref,app))
            if table in INSERTS:c.execute(sql.SQL('GRANT INSERT ON TABLE {} TO {}').format(ref,app))
            if table in DELETES:c.execute(sql.SQL('GRANT DELETE ON TABLE {} TO {}').format(ref,app))
            if table in UPDATES:
                cols=sql.SQL(',').join(sql.Identifier(col) for col in UPDATES[table])
                c.execute(sql.SQL('GRANT UPDATE ({}) ON TABLE {} TO {}').format(cols,ref,app))
        c.execute(sql.SQL('GRANT USAGE ON SEQUENCE {} TO {}').format(sql.Identifier(SCHEMA,SEQUENCE),app))
    verify_app()
    with PostgreSQLStateStore(dsn('app'),schema=SCHEMA):pass
    return {'migration':'verified','app_role':'verified'}


def main(argv=None):
    cli=argparse.ArgumentParser(allow_abbrev=False)
    subs=cli.add_subparsers(dest='command',required=True)
    subs.add_parser('setup')
    bind=subs.add_parser('bind')
    bind.add_argument('--binding-id',required=True)
    bind.add_argument('--max-jobs',required=True,type=int)
    bind.add_argument('--max-parallel',required=True,type=int)
    bind.add_argument('--expires',required=True,type=int)
    bind.add_argument('--approve-fresh-postgres-control',action='store_true',required=True)
    subs.add_parser('status')
    subs.add_parser('results')
    subs.add_parser('scan')
    run=subs.add_parser('run')
    run.add_argument('--poll-seconds',type=int,required=True)
    a=cli.parse_args(argv)
    try:
        if a.command=='setup':result=setup()
        elif a.command=='results':
            verify_app()
            from .stand_pg_results import control_results
            result=control_results(ROOT,dsn('app'))
        else:
            verify_app()
            with PostgreSQLStateStore(dsn('app'),schema=SCHEMA) as store:
                if a.command=='bind':
                    configure(ROOT,store,binding_id=a.binding_id,max_jobs=a.max_jobs,max_parallel=a.max_parallel,
                              expires=a.expires,authorize=a.approve_fresh_postgres_control)
                    result={'bound':True,'metadata_only':True,'external_model_authorized':False}
                elif a.command=='scan':result=scan_once(ROOT,store)
                elif a.command=='status':
                    _,_,q=verify_binding(ROOT,store);result=q.status()
                else:
                    require(1<=a.poll_seconds<=60,'poll')
                    stop=Event()
                    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:stop.set())
                    while not stop.is_set():
                        # Fail closed, no implicit restart/fallback if identity is
                        # changed. Deployment sets restart=no until P2 acceptance.
                        scan_once(ROOT,store)
                        stop.wait(a.poll_seconds)
                    result={'stopped':True}
        print(canonical_json(result).decode(),flush=True)
        return 0
    except Exception as exc:
        code=str(exc)
        safe=code if re.fullmatch(r'(?:occurrence|storage|scope|policy)\.[a-z_]+',code) else 'postgres_control.failed_closed'
        print(canonical_json({'error':safe,'error_class':type(exc).__name__}).decode(),flush=True)
        return 1


if __name__=='__main__':raise SystemExit(main())
