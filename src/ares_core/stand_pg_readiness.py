"""Read-only F07 collector readiness for the explicitly bound PostgreSQL stand."""
from dataclasses import asdict
from pathlib import Path
from .contracts import canonical_json
from .f07_pilot import runtime_binary
from .runtime_stand import CONFIG,_read_json,_decode_config,_binary_digest
from .runtime_delivery_horizon import policy_for
from .postgres import PostgreSQLStateStore
from .postgres_control_binding import verify_binding,local_read
from .postgres_occurrence_queue import require
from .stand_observability import _bundle
from .stand_pg_occurrence_compose import ROOT,SCHEMA,dsn,verify_app

def readiness(root,store):
    root=Path(root)
    d,origin,q=verify_binding(root,store)
    config=_read_json(root/CONFIG,32768,private=True)
    scope,source,operator,capacity,digest=_decode_config(config)
    binary=runtime_binary()
    require(binary is not None and _binary_digest(binary)==digest,'runtime_binary')
    with local_read(root,'runtime.db') as db:
        horizon=policy_for(db,canonical_json(scope),source)
        require(horizon is not None,'delivery_horizon')
    with local_read(root,'bundles.db') as db:
        bundle=_bundle(db,canonical_json(scope).decode(),source,'matches_config')
    require(bundle['active'] is not None,'runtime_bundle')
    from .stand_pg_compose import verify_app as verify_k01
    from .postgres_live_embedding import k01_registry
    verify_k01()
    registry,reader,binding=k01_registry(q)
    try:highwater=reader.snapshot()
    finally:registry.close()
    return {'format':config['format'],'source':source,'scope':scope,'operator_id':operator,
            'active':bundle['active'],'capacity':asdict(capacity),
            'runtime':{'delivery_horizon':{'configured':True}},
            'origin':{'configured':True,'active':True,'policy_digest':d['origin_policy_digest'],
                      'generation_id':origin['generation_id'],'collector_config_sha256':origin['collector_config_sha256'],
                      'source':source},'provider_authority':'postgresql','knowledge':{'backend':'postgresql','published_highwater':highwater}}

def main():
    try:
        verify_app()
        with PostgreSQLStateStore(dsn('app'),schema=SCHEMA) as store:
            print(canonical_json(readiness(ROOT,store)).decode(),flush=True)
        return 0
    except Exception:
        print('{"error":"postgres_control.readiness_unavailable"}',flush=True)
        return 1
if __name__=='__main__':raise SystemExit(main())
