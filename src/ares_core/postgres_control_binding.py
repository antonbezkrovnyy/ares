"""P2 authoritative PG marker and local fresh-only fence.

The local marker is written durably before PG binding, so interruptions fail
closed. No SQLite business migration or rollback is implied. Runtime ingress
remains local F07 and independent; no model egress is authorized here.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
from uuid import uuid4

from .contracts import canonical_json,content_digest,load_json,validate_id
from .postgres_occurrence_queue import PostgreSQLOccurrenceQueue, require, js, _KEYS, pos
from .runtime_stand import CONFIG,_decode_config,_lock,_owned_file,_private_dir,_read_json
from .runtime_live_origin import policy_for
from .sqlite_file_identity import private_sqlite_stat
from .stand_learning import now

MARKER='postgres-control.json'
FORMAT='ares.stand.postgres-control/1'
FIELDS={'format','binding_id','schema','scope','source','operator_id','runtime_stream_id',
        'config_digest','origin_policy_digest','max_jobs','max_parallel','expires_at_epoch'}


def local_marker(root):
    p=Path(root)/MARKER
    require(os.path.lexists(p),'binding_missing')
    d=_read_json(p,32*1024,private=True)
    require(type(d) is dict and set(d)==FIELDS and d['format']==FORMAT and
            validate_id(d['binding_id']) and pos(d['max_jobs']) and pos(d['max_parallel']) and
            d['max_parallel']<=d['max_jobs'] and pos(d['expires_at_epoch']),'binding')
    return d


@contextmanager
def local_read(root,name):
    """SQLite supported WAL-aware read-only transaction; never immutable mode."""
    path=Path(root)/name
    before=private_sqlite_stat(path)
    fd_token=(before.st_dev,before.st_ino)
    for suffix in ('-wal','-shm','-journal'):
        try:private_sqlite_stat(Path(str(path)+suffix))
        except FileNotFoundError:pass
    db=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,isolation_level=None,timeout=5)
    try:
        db.row_factory=sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        after=private_sqlite_stat(path)
        require((after.st_dev,after.st_ino)==fd_token,'local_identity')
        yield db
    finally:
        db.rollback()
        db.close()


def source_identity(root):
    config=_read_json(Path(root)/CONFIG,32*1024,private=True)
    scope,source,operator,_,_=_decode_config(config)
    with local_read(root,'runtime.db') as db:
        streams=db.execute('SELECT id FROM research_stream').fetchall()
        require(len(streams)==1,'stream')
        stream=validate_id(streams[0][0])
        origin=policy_for(db,canonical_json(scope),source)
        require(origin is not None and not origin[3] and origin[0]['runtime_stream_id']==stream and
                origin[0]['operator_id']==operator and now()<origin[0]['expires_at_epoch'],'origin')
    return dict(scope=scope,source=source,operator_id=operator,runtime_stream_id=stream,
                config_digest=content_digest(config),origin_policy_digest=origin[1]),origin[0]


def _fresh_local(root):
    """Do not abandon any existing control state: full migration is later."""
    with local_read(root,'state.db') as db:
        names={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for name in ('f02_history','f02_operations','f02_inbox','f02_outbox','k06_feedback','k06_occurrences',
                     'k06_work','k06_cursors','stand_live_parser_job','stand_live_raw_candidate',
                     'stand_research_cases','stand_worker_jobs','provider_egress_handoff','f04_call','f04_admission'):
            if name in names:
                require(db.execute('SELECT 1 FROM '+name+' LIMIT 1').fetchone() is None,'local_state_requires_migration')


def _marker_write(root,d):
    tmp=root/('.postgres-control-'+d['binding_id']+'.pending')
    fd=_owned_file(tmp,create=True)
    with os.fdopen(fd,'wb') as f:
        f.write(canonical_json(d));f.flush();os.fsync(f.fileno())
    # Caller holds original exclusive owner lock. Do not overwrite any marker.
    require(not os.path.lexists(root/MARKER),'binding_conflict')
    os.rename(tmp,root/MARKER)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def policy_documents(d,origin):
    """These are P2 metadata policy digests, NOT real egress approvals."""
    mode={'format':'ares.k06.live-occurrence-mode/1','scope':d['scope'],'stream_id':d['runtime_stream_id'],
          'source':d['source'],'operator_id':d['operator_id'],'origin_policy_digest':d['origin_policy_digest'],
          'generation_id':origin['generation_id'],'collector_config_sha256':origin['collector_config_sha256'],
          'classification':origin['classification'],'identity_mode':'per_occurrence_v1'}
    disabled=content_digest({'binding_id':d['binding_id'],'format':'ares.p2.model-egress-disabled/1'})
    raw=content_digest({'binding_id':d['binding_id'],'format':'ares.p2.read-only-metadata/1','origin_policy_digest':d['origin_policy_digest']})
    return dict(mode=mode,queue_policy_digest=content_digest(d),raw_policy_digest=raw,
                provider_policy_digest=disabled,max_jobs=d['max_jobs'],max_parallel=d['max_parallel'],expires=d['expires_at_epoch'])


def queue_for(store,d):
    return PostgreSQLOccurrenceQueue(store.session(d['scope'],d['operator_id']),d['runtime_stream_id'],d['source'],d['operator_id'])


def configure(root,store,*,binding_id,max_jobs,max_parallel,expires,authorize):
    """Fresh-only. Existing live/control workers must be stopped before call."""
    require(authorize is True and validate_id(binding_id) and pos(max_jobs) and pos(max_parallel)
            and max_parallel<=max_jobs and pos(expires),'approval')
    root=_private_dir(Path(root).absolute())
    fd=_lock(root)
    try:
        # Owner lock does not fence legacy detached work. Caller must have stopped
        # and observed all old workers; existing business facts force refusal.
        _fresh_local(root)
        identity,origin=source_identity(root)
        with local_read(root,'runtime.db') as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='parser_preview_active'").fetchone():
                # On exact resumed PG binding the local projection may already
                # be present and will be validated by the F07 cache consumer.
                require(os.path.lexists(root/MARKER) or db.execute('SELECT 1 FROM parser_preview_active LIMIT 1').fetchone() is None,
                        'local_overlay_requires_migration')
        require(now()<expires<=origin['expires_at_epoch'],'expiry')
        d={'format':FORMAT,'binding_id':binding_id,'schema':store.schema,**identity,
           'max_jobs':max_jobs,'max_parallel':max_parallel,'expires_at_epoch':expires}
        if os.path.lexists(root/MARKER):
            require(local_marker(root)==d,'binding_conflict')
        else:
            _marker_write(root,d)
        q=queue_for(store,d)
        q._authorized('binding')
        with q.session._native_occurrence_atomic() as db:
            prior=db.execute('SELECT body,digest FROM p2_control_binding WHERE '+_KEYS,q.key).fetchone()
            if prior:
                require(tuple(prior)==(js(d),content_digest(d)),'binding_conflict')
            else:
                # A P1 offline manifest rowid cursor cannot be relabelled F07 seq.
                require(db.execute('SELECT 1 FROM p1_queue WHERE '+_KEYS,q.key).fetchone() is None,'p1_requires_migration')
                db.execute('INSERT INTO p2_control_binding VALUES (%s,%s,%s,%s,%s,%s,%s)',(*q.key,binding_id,js(d),content_digest(d)))
                db.execute('INSERT INTO p2_ingress_cursor VALUES (%s,%s,%s,%s,0)',q.key)
                q.install(**policy_documents(d,origin),authorize=True)
        return d
    finally:os.close(fd)


def verify_binding(root,store):
    d=local_marker(root)
    identity,origin=source_identity(root)
    require(store.schema==d['schema'] and all(d[k]==v for k,v in identity.items()) and
            now()<d['expires_at_epoch'],'binding')
    q=queue_for(store,d)
    q._authorized('binding')
    with q.session._native_occurrence_atomic() as db:
        r=db.execute('SELECT body,digest FROM p2_control_binding WHERE '+_KEYS,q.key).fetchone()
        require(r is not None and tuple(r)==(js(d),content_digest(d)),'binding_conflict')
        cfg,row=q._cfg(db)
        q._active(cfg,row)
        require(cfg['queue_policy_digest']==content_digest(d),'binding_conflict')
    return d,origin,q
