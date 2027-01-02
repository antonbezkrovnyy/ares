"""Task-local existing raw worker ports; no stand owner lock or ingress authority.

Only a previously prepared exact source claim can execute. No new F07 data,
collection, provider consent, K01 publication or active pointer changes.
"""
from copy import deepcopy
import os
from pathlib import Path
from uuid import uuid4
from .contracts import canonical_json,content_digest,load_json
from .compiler import compile_parser_preview
from .runtime_ingress_stand import RuntimeIngressStand,_file_token
from .state import SQLiteStateStore
from .research_reconcile import ResearchReconciler
from .stand_learning import need
from .stand_live_raw import LiveRawJournal
from .stand_live_parser_queue import OccurrenceQueue
from .stand_parser_round import _preview

class DetachedRawStand:
    def __init__(self,root,*,runtime_binary,previous_pin):
        need(not os.path.lexists(Path(root)/"postgres-control.json"),'postgres_control_bound')
        self.ingress=RuntimeIngressStand.open(root,runtime_binary=runtime_binary,busy_timeout_seconds=10);self.store=None
        try:
            self.root=self.ingress.root;self.scope=self.ingress.scope;self.source=self.ingress.source;self.operator_id=self.ingress.operator_id;self.runtime=self.ingress.runtime;self.flow=self.ingress.flow;self.bundles=self.ingress.bundles;self.previous_pin=deepcopy(previous_pin)
            self.binary_token=self._binary_token();self.state_token=_file_token(self.root/'state.db',writable=True);self.store=SQLiteStateStore(self.root/'state.db',existing=True);self.session=self.store.session(self.scope,self.operator_id,roles=('owner',));self.reconciler=ResearchReconciler(self.session,self.flow,existing=True);self.assert_identity()
        except BaseException:self.close();raise
    def _binary_token(self):
        st=self.runtime.binary.stat();return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    def assert_identity(self):
        need(not os.path.lexists(self.root/"postgres-control.json"),'postgres_control_bound')
        self.ingress._assert_identity();need(self._binary_token()==self.binary_token and _file_token(self.root/'state.db',writable=True)==self.state_token and self.ingress.active_pin()==self.previous_pin['baseline_pin'],'detached_raw_identity')
        for suffix in ('-wal','-shm','-journal'):
            path=self.root/('state.db'+suffix)
            if os.path.lexists(path):
                try:_file_token(path,writable=True)
                except FileNotFoundError:pass
    def close(self):
        try:
            if self.store is not None:self.store.close();self.store=None
        finally:self.ingress.close()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def active_pin(self):return self.ingress.active_pin()
    def observation(self,oid):
        self.assert_identity();v=self.flow.status(self.scope,oid);need(v['source']==self.source,'detached_raw_scope');return v
    def feedback(self,oid,attempt):
        self.assert_identity();v=self.reconciler.lookup(oid,attempt);need(v['source']==self.source,'detached_raw_scope');return v
    def read_failed_input(self,oid,attempt,*,authorize_material):
        self.assert_identity();self.feedback(oid,attempt);return self.reconciler.read_input(oid,attempt,authorize_material=authorize_material)
    def ready_parser(self,tid,domain):
        self.assert_identity();membership=self.reconciler.task_binding(tid);t=self.session.get_task(tid);need(membership['source']==self.source and t['owner_domain']=='parser' and t['scope']==self.scope and t['input_refs']==domain.task_inputs and t['goal_criteria']==domain.goal_criteria and t['state']=='REQUESTED','detached_raw_task');return self.session.transition_task(tid,'READY',expected_revision=t['revision'],operation_id=str(uuid4()))

class DetachedRawJournal(LiveRawJournal):
    """Existing manifest read and just-in-time material only; no admission writes."""
    def __init__(self,stand):
        need(type(stand) is DetachedRawStand,'detached_raw_port');self.stand=stand;self.session=stand.session;self.identity={k:getattr(stand,k) for k in ('scope','source','operator_id')};self.key=(self.session.scope_key,stand.source,stand.operator_id);self.stream=stand.flow.research_stream_id
        with self.session.atomic() as db:need({'stand_live_raw_policy','stand_live_raw_manifest'}<={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")},'detached_raw_journal')
    def install(self,*a,**k):raise ValueError('detached_raw.read_only')
    revoke=install;tick=install;scan=install

class DetachedOccurrenceQueue(OccurrenceQueue):
    """Existing claimed-row read/CAS only. No queue creation or claims."""
    def __init__(self,stand):
        need(type(stand) is DetachedRawStand,'detached_raw_port');self.stand=stand;self.session=stand.session;self.scope=stand.scope;self.source=stand.source;self.stream=stand.flow.research_stream_id;self.identity={'scope':self.scope,'source':self.source,'operator_id':stand.operator_id,'runtime_stream_id':self.stream};self.key=(self.session.scope_key,self.stream,self.source,stand.operator_id);self.raw=DetachedRawJournal(stand)
        with self.session.atomic() as db:need({'stand_live_parser_queue','stand_live_parser_job'}<={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")},'detached_raw_queue')
    def install(self,*a,**k):raise ValueError('detached_raw.claim_only')
    revoke=install;scan=install;claim=install;close_claim=install

class SnapshotRoundPort:
    """Only exact previously owner-pinned rule snapshot; not latest overlay or publication."""
    def __init__(self,stand):
        self.stand=stand;self.session=stand.session;self.identity={'scope':stand.scope,'source':stand.source,'operator_id':stand.operator_id};self.key=(self.session.scope_key,stand.source,stand.operator_id);pin=stand.previous_pin
        need(pin['scope']==stand.scope and pin['source_id']==stand.source and pin['overlay_id']==content_digest({k:v for k,v in pin.items() if k!='overlay_id'}) and stand.active_pin()==pin['baseline_pin'],'detached_raw_snapshot')
        if pin['previous_overlay_id'] is None:rules=stand.bundles.rules(pin['baseline_pin'])
        else:
            with self.session.atomic() as db:row=db.execute('SELECT body,digest FROM stand_parser_overlays WHERE scope=? AND source=? AND operator_id=? AND overlay_id=?',(*self.key,pin['overlay_id'])).fetchone()
            need(row is not None,'detached_raw_snapshot');doc=load_json(row['body']);need(content_digest(doc)==row['digest'] and doc['pin']==pin,'detached_raw_snapshot');rules=doc['rules']
        artifact=compile_parser_preview(rules['parsers'],parser_components=rules.get('parser_components'));need(artifact['artifact_digest']==pin['artifact_digest'] and artifact['rules_digest']==pin['rules_digest'],'detached_raw_snapshot');self.pin=deepcopy(pin);self.rules=deepcopy(rules)
    def active_parser_pin(self):self.stand.assert_identity();return deepcopy(self.pin)
    def active_parser_rules(self):self.stand.assert_identity();return deepcopy(self.rules)
    def parse_active(self,records):return {'pin':self.active_parser_pin(),'rows':_preview(self.stand,self.rules,records)}
