"""Private Compose K01 role setup and owner-local one-shot research commands."""
from __future__ import annotations
import os,re,stat,sys
from pathlib import Path
from .contracts import canonical_json
from .knowledge_registry import migrate_knowledge_postgres,PostgreSQLKnowledgeRegistry
from .runtime_stand import RuntimeStand
from .stand_knowledge_backend import DSN_ENV,_policy,_local_absent,_fresh_case_state,configure_postgres
from .stand_research import StandResearch,main as research_main
ROOT=Path('/var/lib/ares')
SCHEMA='ares_knowledge'
DB='ares_k01'
HOST='k01-db'
PORT=5432
SECRET_DIR=Path('/run/k01')
ROLES={'admin':'ares_k01_admin','migrate':'ares_k01_migrate','app':'ares_k01_app'}
INSERT_TABLES=('k01_candidates','k01_evidence','k01_edges','k01_releases','k01_heads','k01_operations','k01_history','k01_stand_binding')
COMMANDS={'prepare','publish-catalog','publish-module','publish-semantic-class','verify-xp-class','publish-parser-component','publish-parser-graph','status','run','publish-parser','publish-descendant','assemble','activate','replay'}
FORBIDDEN_OPTIONS=('--root','--runtime','--authorize-external-model','--temporal-address')
class ComposeKnowledgeError(ValueError):pass

def need(ok,reason):
    if not ok:raise ComposeKnowledgeError('stand_k01_compose.'+reason)

def _secret(name):
    need(name in ROLES,'credential_kind')
    fd=os.open(SECRET_DIR/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        i=os.fstat(f.fileno())
        need(stat.S_ISREG(i.st_mode) and i.st_nlink==1 and stat.S_IMODE(i.st_mode)==0o444 and i.st_size==65,'credential_file')
        data=f.read(66);need(re.fullmatch(rb'[a-f0-9]{64}\n',data) is not None,'credential_format')
        return data[:-1].decode('ascii')

def dsn(name):
    from psycopg.conninfo import make_conninfo
    return make_conninfo(host=HOST,port=PORT,dbname=DB,user=ROLES[name],password=_secret(name),connect_timeout=8)

def setup():
    import psycopg
    from psycopg import sql
    role_flags='rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls,rolinherit'
    with psycopg.connect(dsn('admin')) as conn:
        need(conn.execute('SELECT current_user,current_database()').fetchone()==(ROLES['admin'],DB),'admin_identity')
        conn.execute("SET LOCAL password_encryption TO 'scram-sha-256'")
        for name in ('migrate','app'):
            role=ROLES[name]; ident=sql.Identifier(role)
            row=conn.execute('SELECT '+role_flags+' FROM pg_roles WHERE rolname=%s',(role,)).fetchone()
            if row is None:
                conn.execute(sql.SQL('CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD {}').format(ident,sql.Literal(_secret(name))))
                row=conn.execute('SELECT '+role_flags+' FROM pg_roles WHERE rolname=%s',(role,)).fetchone()
            need(row==(True,False,False,False,False,False,False),'role_flags')
            need(conn.execute('SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON m.member=r.oid WHERE r.rolname=%s',(role,)).fetchone() is None,'role_membership')
        # A pending/interrupted setup may be incomplete but must not contain
        # excess rights. Detect tampering before any ACL rewrite (PostgreSQL
        # may cascade a table REVOKE to column ACLs).
        verify_grants(conn,complete=False)
        conn.execute(sql.SQL('REVOKE ALL ON DATABASE {} FROM PUBLIC').format(sql.Identifier(DB)))
        conn.execute('REVOKE ALL ON SCHEMA public FROM PUBLIC')
        conn.execute(sql.SQL('GRANT CONNECT, CREATE ON DATABASE {} TO {}').format(sql.Identifier(DB),sql.Identifier(ROLES['migrate'])))
        conn.execute(sql.SQL('REVOKE ALL ON DATABASE {} FROM {}').format(sql.Identifier(DB),sql.Identifier(ROLES['app'])))
        conn.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(DB),sql.Identifier(ROLES['app'])))
    migrate_knowledge_postgres(dsn('migrate'),schema=SCHEMA)
    with psycopg.connect(dsn('migrate')) as conn:
        need(conn.execute('SELECT current_user,current_database()').fetchone()==(ROLES['migrate'],DB),'migration_identity')
        app=sql.Identifier(ROLES['app']); schema=sql.Identifier(SCHEMA)
        conn.execute(sql.SQL('REVOKE ALL ON SCHEMA {} FROM PUBLIC').format(schema))
        conn.execute(sql.SQL('REVOKE ALL ON SCHEMA {} FROM {}').format(schema,app))
        conn.execute(sql.SQL('GRANT USAGE ON SCHEMA {} TO {}').format(schema,app))
        for table in ('k01_migrations',*INSERT_TABLES):
            ref=sql.Identifier(SCHEMA,table)
            conn.execute(sql.SQL('REVOKE ALL ON TABLE {} FROM PUBLIC').format(ref))
            conn.execute(sql.SQL('REVOKE ALL ON TABLE {} FROM {}').format(ref,app))
            conn.execute(sql.SQL('GRANT SELECT ON TABLE {} TO {}').format(ref,app))
            if table in INSERT_TABLES:conn.execute(sql.SQL('GRANT INSERT ON TABLE {} TO {}').format(ref,app))
        conn.execute(sql.SQL('GRANT UPDATE (digest) ON TABLE {} TO {}').format(sql.Identifier(SCHEMA,'k01_heads'),app))
    verify_app()
    PostgreSQLKnowledgeRegistry(dsn('app'),schema=SCHEMA).close()
    return {'migration':'verified','app_role':'verified'}

def verify_app():
    import psycopg
    with psycopg.connect(dsn('app')) as conn:
        need(conn.execute("SELECT current_user,current_database(),has_database_privilege(current_user,current_database(),'CREATE'),has_schema_privilege(current_user,%s,'CREATE')",(SCHEMA,)).fetchone()==(ROLES['app'],DB,False,False),'app_identity')
        verify_grants(conn,complete=True)

def verify_grants(conn,*,complete):
    # Explicit effective privileges including PUBLIC and grant options.
    # Before provisioning, absence of expected rights is permitted (pending
    # installation); unexpected granted rights are never silently normalized.
    table_privs=['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER','MAINTAIN']
    column_privs=['SELECT','INSERT','UPDATE','REFERENCES']
    role=ROLES['app']
    for table in ('k01_migrations',*INSERT_TABLES):
        ref=SCHEMA+'.'+table
        oid=conn.execute('SELECT pg_catalog.to_regclass(%s)::oid',(ref,)).fetchone()[0]
        if oid is None:
            need(not complete,'app_grants')
            continue
        rows=conn.execute("SELECT p,has_table_privilege(%s,%s::oid,p),has_table_privilege(%s,%s::oid,p || ' WITH GRANT OPTION') FROM unnest(%s::text[]) p",(role,oid,role,oid,table_privs)).fetchall()
        def valid(allowed,grant,expected):
            return grant is False and (allowed==expected if complete else not allowed or expected)
        need(len(rows)==len(table_privs) and all(valid(allowed,grant,p=='SELECT' or p=='INSERT' and table in INSERT_TABLES)
             for p,allowed,grant in rows),'app_grants')
        rows=conn.execute("SELECT a.attname,p,has_column_privilege(%s,a.attrelid,a.attnum,p),has_column_privilege(%s,a.attrelid,a.attnum,p || ' WITH GRANT OPTION') FROM pg_catalog.pg_attribute a CROSS JOIN unnest(%s::text[]) p WHERE a.attrelid=%s::oid AND a.attnum>0 AND NOT a.attisdropped",(role,role,column_privs,oid)).fetchall()
        need(bool(rows) and len(rows)==len({r[0] for r in rows})*len(column_privs),'app_column_grants')
        need(all(valid(allowed,grant,p=='SELECT' or p=='INSERT' and table in INSERT_TABLES
             or p=='UPDATE' and table=='k01_heads' and column=='digest')
             for column,p,allowed,grant in rows),'app_column_grants')

def dedicated(stand):
    import psycopg
    from psycopg import sql
    key=canonical_json(stand.scope).decode()
    with psycopg.connect(dsn('app')) as conn:
        for table in INSERT_TABLES:
            need(conn.execute(sql.SQL('SELECT 1 FROM {} WHERE scope<>%s LIMIT 1').format(sql.Identifier(SCHEMA,table)),(key,)).fetchone() is None,'database_not_dedicated')

def research(args):
    need(bool(args),'research_command');cmd=args[0]
    # Subparser argparse may permit abbreviated options. Reject every prefix
    # of prohibited options, not merely the complete spelling.
    need(not any(a.startswith('--') and any(x.startswith(a.split('=',1)[0])
             for x in FORBIDDEN_OPTIONS) for a in args),'research_policy')
    if cmd=='preflight':
        need(len(args)==1,'research_command')
        with RuntimeStand.open(ROOT) as stand:
            _local_absent(stand); p=_policy(stand)
            if p is not None:need(p['schema']==SCHEMA,'schema_identity')
            if p is None or p['state']=='pending':_fresh_case_state(stand)
            return {'state':p['state'] if p else 'fresh','scope':stand.scope,'source':stand.source}
    os.environ[DSN_ENV]=dsn('app')
    verify_app()
    if cmd=='results':
        need(len(args)==1,'research_command')
        from .stand_pg_results import k01_results
        return k01_results(ROOT,dsn('app'))
    if cmd in {'configure','verify'}:
        need(len(args)==1,'research_command')
        with RuntimeStand.open(ROOT) as stand:
            dedicated(stand)
            if cmd=='configure':return configure_postgres(stand,SCHEMA)
            p=_policy(stand);need(p is not None and p['schema']==SCHEMA and p['state']=='active','binding_inactive')
            with StandResearch(stand) as svc:
                need(isinstance(svc.registry,PostgreSQLKnowledgeRegistry),'backend')
                return {'backend':'postgres','binding':'verified','scope':stand.scope,'source':stand.source,'published_highwater':svc.reader.snapshot()}
    need(cmd in COMMANDS,'research_command')
    return research_main(['--root',str(ROOT),*args])

def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    try:
        need(bool(args),'command')
        if args==['setup']:result=setup()
        elif args[0]=='research':result=research(args[1:])
        else:raise ComposeKnowledgeError('stand_k01_compose.command')
        if type(result) is int:return result
        print(canonical_json(result).decode());return 0
    except ComposeKnowledgeError as e:
        print(canonical_json({'error':str(e)}).decode());return 1
    except Exception:
        print('{"error":"stand_k01_compose.failed_closed"}');return 1
if __name__=='__main__':raise SystemExit(main())
