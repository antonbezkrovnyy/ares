"""One opt-in stand daemon: independent recover/collect, private Temporal control.
Standard caller has no provider authority. Only trusted synthetic test host can
supply an exact already-approved binding with its actual local peer.
"""
from __future__ import annotations
import asyncio
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4
from .contracts import canonical_json,content_digest,load_json
from .runtime_stand import RuntimeStand,StandError,_publish_local,_private_dir
from .runtime_flow import sqlite_busy
from .nats_transport import DeliveryPolicy,TransportError
from .stand_worker import _daemon_lock,_identity
from .stand_learning_supervisor import LearningSupervisor
from .stand_control_backend import ControlLimits,supervisor_task_queue,supervisor_workflow_id
class StandControlError(ValueError):pass

class StandControlPollError(StandControlError):
    """Fixed stage and error category; never serialize exception arguments."""
    _STAGES=frozenset({'open','identity','bind','recover_initial','collect','broker','supervisor','journal','close'})
    _CLASSES=frozenset({'FileNotFoundError','PermissionError','OSError','OperationalError','DatabaseError',
                       'IntegrityError','StandError','FlowError','FlowBusy','StreamProtocolFault','ReconcileError',
                       'SupervisorComposeError','ComposeKnowledgeError','KnowledgeBackendError','WorkerError',
                       'LearningError','BundleError','TransportError','StateError','ContractError','ValueError',
                       'TypeError','KeyError','AttributeError','RuntimeError','TimeoutError'})
    def __init__(self,phase,error):
        super().__init__('stand_control.poll_failed')
        self.phase=phase if phase in self._STAGES else 'unknown'
        name=type(error).__name__
        self.error_class=name if name in self._CLASSES else 'OtherError'

def need(ok,reason):
    if not ok:raise StandControlError('stand_control.'+reason)
def _json(v):return canonical_json(v).decode()
@dataclass(frozen=True)
class PollLimits:
    poll_seconds:int
    collect_limit:int
    publish_limit:int=0
    def __post_init__(self):
        need(type(self.poll_seconds) is int and 1<=self.poll_seconds<=3600 and type(self.collect_limit) is int and 1<=self.collect_limit<=128 and type(self.publish_limit) is int and 0<=self.publish_limit<=1000,'poll_limits')
def _project(st):
    return {k:st[k] for k in ('scope','source','operator_id','policy_digest','enabled','phase','operator_reconcile_required')}
def _control_result(result):
    return {k:result[k] for k in ('status','phase','enabled','operator_reconcile_required') if k in result}
def _journal(stand,identity,record):
    with stand.session.atomic() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS stand_control_observation(scope TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,body TEXT NOT NULL,body_digest TEXT NOT NULL,PRIMARY KEY(scope,source,operator_id))''')
        key=(stand.session.scope_key,identity['source'],identity['operator_id'])
        db.execute('INSERT INTO stand_control_observation VALUES(?,?,?,?,?) ON CONFLICT(scope,source,operator_id) DO UPDATE SET body=excluded.body,body_digest=excluded.body_digest',(*key,_json(record),content_digest(record)))
def _poll(root,runtime,identity,limits,broker_url,broker_policy,record,verify_context):
    phase='open'
    try:
        with RuntimeStand.open(root,runtime_binary=runtime) as stand:
            phase='identity';need(all(getattr(stand,k)==v for k,v in identity.items()),'identity_changed')
            phase='bind'
            if verify_context is not None:verify_context(stand)
            phase='recover_initial';n=stand.recover_initial(limit=limits.collect_limit)
            phase='collect';rows=stand.collect(limit=limits.collect_limit)
            phase='broker';broker={'status':'disabled'}
            if broker_policy is not None:
                try:
                    report=asyncio.run(_publish_local(stand,broker_url,limits.publish_limit,broker_policy))
                    broker={'status':'polled','published':report['published'],'failed':report['failed'],'failure_reason':report['failure_reason']}
                except (StandError,TransportError,ImportError):broker={'status':'unavailable'}
            phase='supervisor';st=_project(LearningSupervisor(stand).status())
            record={**record,'recorded_polls':record['recorded_polls']+1,'recorded_recovered_initial':record['recorded_recovered_initial']+n,'recorded_collected':record['recorded_collected']+len(rows),'recorded_published':record['recorded_published']+broker.get('published',0),'recorded_publish_failures':record['recorded_publish_failures']+broker.get('failed',0),'supervisor':st,'broker':broker}
            phase='journal';_journal(stand,identity,record)
            phase='close'
            return record
    except Exception as exc:
        # Only the exact SQLite BUSY/LOCKED codes and existing owner-lock busy
        # are retryable. Missing primary files, integrity, unsafe mounts and
        # protocol faults remain failures. No provider authority is introduced.
        if sqlite_busy(exc) or (isinstance(exc,StandError) and str(exc)=='stand.busy'):
            raise StandError('stand.busy') from None
        raise StandControlPollError(phase,exc) from None

def _record_exit(root,runtime,identity,record):
    try:
        with RuntimeStand.open(root,runtime_binary=runtime) as stand:
            need(all(getattr(stand,k)==v for k,v in identity.items()),'identity_changed');_journal(stand,identity,record)
    except Exception as e:
        if not (sqlite_busy(e) or isinstance(e,StandError) and str(e)=='stand.busy'):raise

def status(root,*,runtime_binary=None):
    with RuntimeStand.open(root,runtime_binary=runtime_binary) as stand:
        identity={k:getattr(stand,k) for k in ('scope','source','operator_id')}
        with stand.session.atomic() as db:
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stand_control_observation'").fetchone()
            row=db.execute('SELECT body,body_digest FROM stand_control_observation WHERE scope=? AND source=? AND operator_id=?',(stand.session.scope_key,stand.source,stand.operator_id)).fetchone() if exists else None
        latest=load_json(row[0]) if row else None
        if row:need(content_digest(latest)==row[1],'observation_integrity')
        return {**identity,'latest_recorded':latest,'supervisor':_project(LearningSupervisor(stand).status()),'liveness':'not_probed'}
async def run_control(*,root,runtime_binary=None,client=None,poll_limits,control_limits,stop,broker_url=None,broker_policy=None,authorized_binding=None,verify_context=None):
    need(type(poll_limits) is PollLimits and type(control_limits) is ControlLimits and isinstance(stop,asyncio.Event),'limits')
    need((broker_policy is None and broker_url is None and poll_limits.publish_limit==0) or (type(broker_policy) is DeliveryPolicy and type(broker_url) is str and poll_limits.publish_limit>0),'broker_policy')
    if broker_policy is not None:
        try:u=urlsplit(broker_url);local=u.scheme=='nats' and u.hostname in ('127.0.0.1','localhost','::1','nats') and u.port is not None and 1<=u.port<=65535 and not(u.query or u.fragment or u.path not in ('','/'))
        except ValueError:local=False
        need(local,'local_broker_only')
    if authorized_binding is not None:
        need(client is not None and type(authorized_binding) is dict and set(authorized_binding)=={'scope','source','operator_id','policy_digest'},'synthetic_binding')
        authorized_binding=load_json(canonical_json(authorized_binding))
    root=_private_dir(Path(root));identity=None
    record={'run_id':str(uuid4()),'provider_mode':'local_provider_unconfigured' if authorized_binding is None else 'explicit_synthetic_peer','recorded_polls':0,'recorded_recovered_initial':0,'recorded_collected':0,'recorded_published':0,'recorded_publish_failures':0,'supervisor':None,'broker':{'status':'not_polled'},'workflow':None,'stopped':False,'liveness':'not_probed'}
    worker=None;result_task=None;worker_stop=asyncio.Event();verified=False;completed=False
    def unavailable(reason):return {'id':supervisor_workflow_id(authorized_binding),'status':'unavailable','phase':reason,'enabled':False,'operator_reconcile_required':True}
    with _daemon_lock(root):
        # A concurrent read-only status check may briefly hold the owner lock
        # at startup. Keep the one daemon lease and retry, never lose collection.
        while identity is None and not stop.is_set():
            try:identity=await asyncio.to_thread(_identity,root)
            except StandError as e:
                if str(e)!='stand.busy':raise
                try:await asyncio.wait_for(stop.wait(),timeout=poll_limits.poll_seconds)
                except TimeoutError:pass
        if identity is None:return {**record,'stopped':True}
        if authorized_binding is not None:
            need(all(authorized_binding[k]==v for k,v in identity.items()),'synthetic_binding')
            # Default collection needs neither Temporal SDK nor a provider client.
            try:from .stand_control_temporal import notify_supervisor,run_supervisor_worker
            except ImportError:raise StandControlError('stand_control.temporal_sdk_unavailable') from None
        try:
            while not stop.is_set():
                try:
                    record=await asyncio.to_thread(_poll,root,runtime_binary,identity,poll_limits,broker_url,broker_policy,record,verify_context if not verified else None);verified=True
                except StandError as e:
                    if str(e)!='stand.busy':raise
                st=record['supervisor']
                if authorized_binding is not None and st is not None and not completed:
                    need(all(st[k]==v for k,v in authorized_binding.items()),'synthetic_policy_changed')
                    if st['enabled'] and worker is None:
                        q=supervisor_task_queue(authorized_binding)
                        try:
                            h=await notify_supervisor(client,authorized_binding,task_queue=q,limits=control_limits)
                            worker=asyncio.create_task(run_supervisor_worker(client,root=root,runtime_binary=runtime_binary,binding=authorized_binding,task_queue=q,limits=control_limits,stop=worker_stop))
                            result_task=asyncio.create_task(h.result());record={**record,'workflow':{'id':supervisor_workflow_id(authorized_binding),'status':'not_yet_observed'}}
                        except Exception:
                            # Never fabricate completion or start another effect
                            # after a transport failure. Collection remains useful.
                            record={**record,'workflow':unavailable('control_start_unavailable')};completed=True
                    if worker is not None and worker.done() and not stop.is_set():
                        try:await worker
                        except Exception:pass
                        record={**record,'workflow':unavailable('control_worker_stopped')};completed=True
                    if result_task is not None and result_task.done() and not completed:
                        try:v=_control_result(result_task.result())
                        except Exception:v=unavailable('control_result_unavailable')
                        record={**record,'workflow':{'id':supervisor_workflow_id(authorized_binding),**v}};completed=True
                try:await asyncio.wait_for(stop.wait(),timeout=poll_limits.poll_seconds)
                except TimeoutError:pass
        finally:
            worker_stop.set()
            try:
                if worker is not None:
                    try:await worker
                    except Exception:
                        if authorized_binding is not None and not completed:record={**record,'workflow':unavailable('control_worker_stopped')}
            finally:
                if result_task is not None:
                    if not result_task.done():result_task.cancel()
                    await asyncio.gather(result_task,return_exceptions=True)
                record={**record,'stopped':True};await asyncio.to_thread(_record_exit,root,runtime_binary,identity,record)
    return record
