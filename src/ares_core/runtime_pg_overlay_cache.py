"""F07-only consumer of a PG publisher's atomic full-artifact cache.

Runs once per ingress attachment (batch), not per event. No PG connection.
This local SQLite projection is owned by F07 and preserves prior attempts;
it is not a second business registry/authority.
"""
import os
from pathlib import Path
from .contracts import canonical_json,content_digest,MAX_WIRE_BYTES
from .runtime_stand import _read_json,_need
from . import runtime_parser_overlay as preview

MARKER='postgres-control.json'
CACHE='pg-parser-overlay.json'
SCHEMA="""CREATE TABLE IF NOT EXISTS pg_parser_cache_generation(
 scope BLOB NOT NULL,source TEXT NOT NULL,generation INTEGER NOT NULL,
 overlay_id TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,source))"""


def sync(ingress):
    root=Path(ingress.root)
    marker_path=root/MARKER
    if not os.path.lexists(marker_path):return
    marker=_read_json(marker_path,32*1024,private=True)
    _need(marker['format']=='ares.stand.postgres-control/1' and
          (marker['scope'],marker['source'],marker['operator_id'],marker['runtime_stream_id'],marker['config_digest'])==
          (ingress.scope,ingress.source,ingress.operator_id,ingress.stream_id,ingress.config_digest),'cache.binding')
    flow=ingress.flow;sb=canonical_json(ingress.scope);source=ingress.source
    path=root/CACHE
    if not os.path.lexists(path):
        with flow._tx():
            exists=flow.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pg_parser_cache_generation'").fetchone()
            _need(not exists or flow.db.execute('SELECT 1 FROM pg_parser_cache_generation WHERE scope=? AND source=?',(sb,source)).fetchone() is None,'cache.missing')
            _need(preview.active(flow.db,sb,source) is None,'cache.unbound_overlay')
        return
    wire=_read_json(path,MAX_WIRE_BYTES,private=True)
    _need(type(wire) is dict and set(wire)=={'body','digest'} and content_digest(wire['body'])==wire['digest'],'cache.digest')
    b=wire['body']
    _need(set(b)=={'format','binding_digest','generation','overlay'} and b['format']=='ares.pg.parser-overlay-cache/1' and
          b['binding_digest']==content_digest(marker) and type(b['generation']) is int and b['generation']>0,'cache.binding')
    doc=b['overlay'];pin=doc['pin'];art=doc['artifact']
    _need(set(doc)=={'pin','artifact','provisional'} and doc['provisional'] is True and set(pin)==preview.PIN_FIELDS and
          pin['scope']==ingress.scope and pin['source_id']==source and pin['baseline_pin']==ingress.active_pin() and
          content_digest({k:v for k,v in pin.items() if k!='overlay_id'})==pin['overlay_id'] and
          pin['artifact_digest']==art['artifact_digest'] and pin['rules_digest']==art['rules_digest'],'cache.pin')
    # Read projection first; native validation only for a new immutable generation.
    with flow._tx():
        exists=flow.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pg_parser_cache_generation'").fetchone()
        old=flow.db.execute('SELECT generation,overlay_id,digest FROM pg_parser_cache_generation WHERE scope=? AND source=?',(sb,source)).fetchone() if exists else None
        current=preview.active(flow.db,sb,source)
        if old is not None:
            _need(old['generation']<=b['generation'] and current is not None and current['pin']['overlay_id']==old['overlay_id'],'cache.generation')
            if old['generation']==b['generation']:
                _need(old['digest']==wire['digest'] and current==doc,'cache.generation')
                return
        else:_need(current is None,'cache.unbound_overlay')
    _need(ingress.runtime._call('parse-preview',art,[])==[],'cache.artifact')
    with flow._tx():
        for stmt in preview.SCHEMA:flow.db.execute(stmt)
        flow.db.execute(SCHEMA)
        latest=flow.db.execute('SELECT generation,overlay_id,digest FROM pg_parser_cache_generation WHERE scope=? AND source=?',(sb,source)).fetchone()
        if latest:
            if latest['generation']==b['generation']:
                _need(latest['digest']==wire['digest'] and preview.active(flow.db,sb,source)==doc,'cache.generation')
                return
            _need(latest['generation']<b['generation'],'cache.generation')
        else:_need(preview.active(flow.db,sb,source) is None,'cache.unbound_overlay')
        oid=pin['overlay_id']
        record=flow.db.execute('SELECT 1 FROM parser_preview_artifact WHERE scope=? AND source=? AND overlay_id=?',(sb,source,oid)).fetchone()
        if record:_need(preview._record(flow.db,sb,source,oid)==doc,'cache.artifact')
        else:flow.db.execute('INSERT INTO parser_preview_artifact VALUES(?,?,?,?,?)',(sb,source,oid,canonical_json(doc),content_digest(doc)))
        flow.db.execute('INSERT INTO parser_preview_active VALUES(?,?,?) ON CONFLICT(scope,source) DO UPDATE SET overlay_id=excluded.overlay_id',(sb,source,oid))
        flow.db.execute('INSERT INTO pg_parser_cache_generation VALUES(?,?,?,?,?) ON CONFLICT(scope,source) DO UPDATE SET generation=excluded.generation,overlay_id=excluded.overlay_id,digest=excluded.digest',
                        (sb,source,b['generation'],oid,wire['digest']))
