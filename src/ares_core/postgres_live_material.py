"""P2 local-only lexical worker preparation from a PostgreSQL claim.

RAW is read explicitly from the unchanged, WAL-aware F07 source only after a
trusted owner approves local material. No external model route, projection,
credential or provider consent is created. Domain journals are in-memory.
"""
from contextlib import contextmanager
from dataclasses import dataclass,field
import os
from pathlib import Path

from .contracts import canonical_json,content_digest,digest_bytes,load_json
from .postgres_control_binding import local_read,verify_binding
from .postgres_f07_bridge import page,manifest_from_entry
from .postgres_occurrence_queue import require,_KEYS
from .runtime_stand import CONFIG,_read_json,_decode_config,_binary_digest
from .sqlite_file_identity import private_sqlite_stat
from .runtime_live_origin import policy_for
from .live_raw_contract import check_source
from .f07_pilot import RustRuntime,runtime_binary
from .bundle_registry import BundleRegistry
from .stand_live_lexical import LiveLexicalResearchDomain,_rows
from .research_reconcile import TaskPlan
from .postgres_occurrence_control import PostgreSQLOccurrenceControl
from .scheduler import Scheduler


def _check_claim(q,claim,expected_state="claimed"):
    q._authorized('local_material')
    with q.session._native_occurrence_atomic() as db:
        cfg,row=q._cfg(db);q._active(cfg,row)
        r=db.execute('SELECT * FROM p1_job WHERE '+_KEYS+' AND observation=%s AND attempt=%s',
                     (*q.key,claim['observation'],claim['attempt'])).fetchone()
        require(r is not None and q._job(r)==claim and claim['state']==expected_state and
                row['digest']==claim['policy_digest'] and q._now()<(min(claim['expires'],claim['lease_until']) if expected_state=='claimed' else claim['expires']),
                'claim_stale')


def _read_material(root,store,claim,*,runtime,expected_state="claimed",require_unknown=True):
    d,source,q=verify_binding(root,store)
    _check_claim(q,claim,expected_state)
    seq=claim['first_seq']
    entries,_=page(root,d,source,seq-1,1)
    require(len(entries)==1 and entries[0]['sequence']==seq,'material_unavailable')
    r=entries[0]
    f=r['feedback']
    require(f['observation_id']==claim['observation'] and f['attempt']==1 and f['outcome']=='unknown_format' and
            r['retained'] and r['current'],'material_unavailable')
    m=manifest_from_entry(d,source,r,claim['feedback_id'])
    require(content_digest(m)==claim['manifest_digest'] and q._now()<m['expires_at_epoch'],'material_changed')
    live_source=check_source({**m['raw_source'],'material_manifest_digest':claim['manifest_digest'],
                              'material_expires_at_epoch':m['expires_at_epoch']},material=True)
    sb=canonical_json(d['scope'])
    with local_read(root,'runtime.db') as db:
        cfg=policy_for(db,sb,d['source'])
        require(cfg is not None and not cfg[3] and cfg[0]==source and cfg[1]==d['origin_policy_digest'],'origin')
        local_overlay=None
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='parser_preview_active'").fetchone():
            local_overlay=db.execute('SELECT overlay_id FROM parser_preview_active WHERE scope=? AND source=?',
                                     (sb,d['source'])).fetchone()
        row=db.execute("""SELECT o.raw,o.digest,o.expires,o.availability,o.active_attempt,o.outcome,a.pin,p.digest
                            FROM obs o JOIN attempts a ON a.observation=o.id AND a.revision=1
                            JOIN live_origin_receipt p ON p.observation=o.id
                            WHERE o.scope=? AND o.source=? AND o.id=?""",
                       (sb,d['source'],claim['observation'])).fetchone()
        require(row is not None and row['raw'] is not None and row['availability']=='retained' and
                row['active_attempt']==1 and row['outcome']=='unknown_format' and q._now()<row['expires'] and
                row[1]==m['input_digest'] and row[7]==m['origin_digest'] and
                load_json(row['pin'])==m['pin'] and digest_bytes(row['raw'])==m['input_digest'] and
                len(row['raw'])==m['input_bytes'],'material_changed')
        raw=row['raw'].decode('utf-8','strict')
    config=_read_json(Path(root)/CONFIG,32*1024,private=True)
    _,_,_,_,sha=_decode_config(config)
    binary=runtime_binary(runtime)
    require(binary is not None and binary.is_file() and os.access(binary,os.X_OK) and _binary_digest(binary)==sha,
            'runtime_identity')
    # Existing read_export port only; no SQLite registry writes.
    bundle_path=Path(root)/'bundles.db'
    private_sqlite_stat(bundle_path)
    native=RustRuntime(binary,isolated_environment=True)
    bundles=BundleRegistry(bundle_path,native.gate,mode='read_export')
    pin=bundles.pin(d['scope'],d['source'])
    require(pin==m['pin'],'active_pin_changed')
    rules=bundles.rules(pin)
    from .postgres_overlay_registry import active_overlay,is_overlay
    overlay=active_overlay(q)
    if local_overlay is not None:
        require(is_overlay(q,local_overlay[0]),'overlay_requires_migration')
    if overlay:
        require(overlay['pin']['baseline_pin']==pin,'baseline_changed')
        rules=overlay['rules']
    prior=[x['raw'] for x in bundles.evidence(pin)['examples'] if x['source']==d['source'] and x['scope']==d['scope']]
    require(bool(prior),'prior_evidence')
    # This lexical candidate contract does not prove component-graph semantics.
    require(not rules.get('parser_components'),'unsupported_component_proof')
    if require_unknown:
        result=_rows(native,rules['parsers'],d['scope'],d['source'],[raw])
        require(result[0]['outcome']=='unknown_format','already_recognized')
    _check_claim(q,claim,expected_state)
    return d,q,m,live_source,raw,rules,prior,binary


@dataclass
class PreparedLexical:
    """Private, task-local capabilities; never serialize this Python object."""
    root:Path
    store:object=field(repr=False)
    claim:dict
    manifest:dict
    live_source:dict
    domain:LiveLexicalResearchDomain=field(repr=False)
    control:PostgreSQLOccurrenceControl=field(repr=False)
    runtime:Path
    task:dict
    _peers_digest:str
    _prior_digest:str
    semantic:object=field(default=None,repr=False)

    def current(self):
        d,q,m,source,raw,rules,prior,_=_read_material(self.root,self.store,self.claim,runtime=self.runtime)
        require(m==self.manifest and source==self.live_source and digest_bytes(raw.encode())==m['input_digest'] and
                content_digest(rules['parsers'])==self._peers_digest and content_digest(prior)==self._prior_digest,'material_changed')
        return {'manifest_digest':self.claim['manifest_digest'],'input_digest':m['input_digest'],
                'prior_rows_digest':self._prior_digest,'peers_digest':self._peers_digest}

    def admit(self,operation,*,ttl_seconds=None,deadline_epoch=None,executor_id=None,authorize):
        self.current()
        return self.control.admit(self.claim,operation,ttl_seconds=ttl_seconds,deadline_epoch=deadline_epoch,executor_id=executor_id,authorize=authorize)


@contextmanager
def prepare_live_lexical(root,store,claim,*,runtime=None,scheduler_capacity=None,authorize_local_material,semantic_factory=None,search_factory=None):
    require(authorize_local_material is True,'local_material_approval')
    d,q,m,source,raw,rules,prior,binary=_read_material(root,store,claim,runtime=runtime)
    semantic=domain=None
    try:
        require((semantic_factory is None or callable(semantic_factory)) and (search_factory is None or callable(search_factory)),'material_factory')
        semantic=semantic_factory(root,store,q,raw,claim) if semantic_factory is not None else None
        search=search_factory(root,store,q,raw,claim) if search_factory is not None else None
        domain=LiveLexicalResearchDomain(d['scope'],source=d['source'],
                rule_id='live.raw.'+content_digest({'observation':claim['observation'],'attempt':1,'manifest':claim['manifest_digest']}),
                training=[raw],competing_rules=rules['parsers'],live_raw_source=source,runtime=binary,prior_rows=prior,web_search=search,
                **({'catalog':semantic.catalog,'semantic_query':semantic.semantic} if semantic is not None else {}))
        scheduler=Scheduler(q.session,None if scheduler_capacity is None else {'research':scheduler_capacity})
        control=PostgreSQLOccurrenceControl(q,scheduler)
        task=control.prepare(claim,TaskPlan.for_domain(domain),authorize=True)
        yield PreparedLexical(Path(root),store,claim,m,source,domain,control,binary,task,
                               content_digest(rules['parsers']),content_digest(prior),semantic)
    finally:
        if domain is not None:domain.close()
        if semantic is not None:semantic.close()
