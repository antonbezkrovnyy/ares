"""P2 PostgreSQL K06 task binding and real F04 admission for a current P1 claim.

Domain plan supplied by trusted owner. A manifest and a claim do not authorize
material access or model egress. This module does not construct provider routes.
"""
from uuid import UUID
from copy import deepcopy
from .contracts import content_digest, load_json, validate_id
from .postgres_occurrence_queue import PostgreSQLOccurrenceQueue, require, js, _KEYS, pos
from .research_reconcile import TaskPlan, _OCCURRENCE_MODE
from .scheduler import Scheduler
from ._f04 import ControlError


def op(value):
    return str(UUID(hex=content_digest(value)[:32],version=4))


class PostgreSQLOccurrenceControl:
    def __init__(self, queue, scheduler):
        require(isinstance(queue,PostgreSQLOccurrenceQueue) and isinstance(scheduler,Scheduler)
                and queue.session is scheduler.session,'transaction_domain')
        self.queue=queue
        self.session=queue.session
        self.scheduler=scheduler
        self.key=queue.key

    def _current(self,db,claim):
        cfg,row=self.queue._cfg(db)
        self.queue._active(cfg,row)
        require(type(claim) is dict and claim.get('state')=='claimed','claim')
        r=db.execute('SELECT * FROM p1_job WHERE '+_KEYS+' AND observation=%s AND attempt=%s FOR UPDATE',
                     (*self.key,validate_id(claim['observation']),claim['attempt'])).fetchone()
        require(r is not None,'claim')
        current=self.queue._job(r)
        require(current==claim and current['policy_digest']==row['digest'] and
                self.queue._now()<min(current['expires'],current['lease_until']),'claim_stale')
        return current

    def _feedback(self,db,claim):
        row=db.execute('SELECT f.fingerprint,f.origin,o.resolution FROM k06_feedback f JOIN k06_occurrences o ON o.scope=f.scope AND o.feedback=f.id WHERE f.scope=%s AND o.stream=%s AND o.observation=%s AND o.revision=%s AND f.id=%s',
                       (*self.key[:2],claim['observation'],claim['attempt'],claim['feedback_id'])).fetchone()
        require(row is not None and row['resolution'] is None,'feedback')
        origin=load_json(row['origin'])
        require(content_digest(origin)==row['fingerprint'] and origin['identity_mode']==_OCCURRENCE_MODE and
                (origin['observation_id'],origin['attempt'],origin['scope'],origin['stream_id'],origin['source'],origin['outcome'])==
                (claim['observation'],claim['attempt'],self.queue.scope,self.queue.stream,self.queue.source,'unknown_format'),
                'feedback')
        return {'entity':{'scope':self.queue.scope,'kind':'runtime_feedback','id':claim['feedback_id']},
                'revision':1,'content_digest':row['fingerprint']}

    def _bound(self,db,claim):
        row=db.execute('SELECT * FROM p2_claim_task WHERE '+_KEYS+' AND observation=%s AND attempt=%s',
                       (*self.key,claim['observation'],claim['attempt'])).fetchone()
        if row is None:return None
        b=load_json(row['body'])
        require(content_digest(b)==row['digest'] and
                (b['claim_id'],b['claim_revision'],b['task_id'],b['plan_digest'])==
                tuple(row[k] for k in ('claim_id','claim_revision','task','plan_digest')) and
                (b['claim_id'],b['claim_revision'])==(claim['claim_id'],claim['revision']),'binding')
        return b

    def prepare(self,claim,plan,*,authorize):
        self.queue._authorized('prepare')
        require(authorize is True and isinstance(plan,TaskPlan) and type(plan.input_refs) is tuple and
                0<len(plan.input_refs)<=32 and isinstance(plan.goal_criteria,(dict,tuple,list)) and
                len(plan.goal_criteria)<=32,'plan')
        inputs=deepcopy(list(plan.input_refs))
        goals=deepcopy(plan.goal_criteria) if isinstance(plan.goal_criteria,dict) else list(deepcopy(plan.goal_criteria))
        pd=content_digest({'kind':plan.kind,'inputs':inputs,'goals':goals})
        with self.session._native_occurrence_atomic() as db:
            self._current(db,claim)
            ref=self._feedback(db,claim)
            b=self._bound(db,claim)
            existing=db.execute('SELECT task,plan_digest FROM k06_work WHERE scope=%s AND feedback=%s AND domain=%s',
                                (self.key[0],claim['feedback_id'],'parser')).fetchone()
            if b:
                require(b['plan_digest']==pd and existing is not None and tuple(existing)==(b['task_id'],pd),'plan_conflict')
                task=self.session.get_task(b['task_id'])
                require(task['trigger_ref']==ref and task['input_refs']==inputs and task['goal_criteria']==goals,'binding')
                return task
            require(existing is None,'unbound_task')
            stable={'scope':self.queue.scope,'stream':self.queue.stream,'source':self.queue.source,
                    'operator':self.queue.operator,'observation':claim['observation'],'attempt':claim['attempt']}
            tid=op([stable,'p2-parser-task'])
            task=self.session.create_task(tid,owner_domain='parser',kind=plan.kind,
                operation_id=op([stable,'p2-enqueue']),trigger_ref=ref,input_refs=inputs,goal_criteria=goals)
            db.execute('INSERT INTO k06_work VALUES (%s,%s,%s,%s,%s)',(self.key[0],claim['feedback_id'],'parser',tid,pd))
            task=self.session.transition_task(tid,'READY',expected_revision=task['revision'],
                                              operation_id=op([stable,'p2-ready']))
            b={'claim_id':claim['claim_id'],'claim_revision':claim['revision'],'task_id':tid,'plan_digest':pd,
               'manifest_digest':claim['manifest_digest'],'feedback_ref':ref}
            db.execute('INSERT INTO p2_claim_task VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                       (*self.key,claim['observation'],claim['attempt'],b['claim_id'],b['claim_revision'],tid,pd,js(b),content_digest(b)))
            return task

    def admit(self,claim,operation,*,ttl_seconds=None,deadline_epoch=None,authorize,executor_id=None):
        self.queue._authorized('admit')
        require(authorize is True and ((deadline_epoch is None and pos(ttl_seconds) and ttl_seconds<=86400) or (ttl_seconds is None and pos(deadline_epoch))),'approval')
        validate_id(operation)
        executor=self.session.principal_id if executor_id is None else validate_id(executor_id)
        with self.session._native_occurrence_atomic() as db:
            self.queue._cfg(db)
            request={'action':'p2_admit','claim_digest':content_digest(claim),'executor_id':executor}
            if deadline_epoch is None:request['ttl_seconds']=ttl_seconds
            else:request['deadline_epoch']=deadline_epoch
            def apply():
                self._current(db,claim)
                b=self._bound(db,claim)
                require(b is not None,'task_missing')
                now_=self.queue._now();effective=ttl_seconds
                if deadline_epoch is not None:
                    require(deadline_epoch<=min(claim['expires'],claim['lease_until']),'deadline')
                    # Scheduler uses subsecond wall time; reserve the current
                    # partial second so its expiry cannot exceed the epoch fence.
                    effective=deadline_epoch-now_-1
                require(pos(effective) and effective<=86400 and now_+effective<=min(claim['expires'],claim['lease_until']),'deadline')
                task=self.session.get_task(b['task_id'])
                if task['state']=='WAIT_RESOURCE':
                    task=self.session.transition_task(task['task_id'],'READY',expected_revision=task['revision'],
                                operation_id=op([operation,'ready-retry']))
                require(task['state']=='READY','task_state')
                try:
                    admission=self.scheduler.start(task['task_id'],op([operation,'attempt']),
                        expected_revision=task['revision'],operation_id=op([operation,'scheduler']),ttl_seconds=effective,executor_id=executor)
                except ControlError as exc:
                    if exc.code!='resource.unavailable':raise
                    return {'state':'WAIT_RESOURCE','task_id':task['task_id']}
                return {'state':'admitted','task_id':task['task_id'],'admission':admission}
            # Receipt readback may return a historical admission. It is not grant:
            # executor must assert_current immediately before each effect.
            return self.queue._receipt(db,operation,request,apply)

    def assert_current(self,claim,admission):
        self.queue._authorized('assert')
        with self.session._native_occurrence_atomic() as db:
            self._current(db,claim)
            b=self._bound(db,claim)
            require(b is not None and admission['task_ref']=={'kind':'task','id':b['task_id'],'scope':self.queue.scope},
                    'binding')
            return self.scheduler.assert_live(admission['admission_id'],b['task_id'],admission['attempt_id'],admission['epoch'])
