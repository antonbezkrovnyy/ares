"""P3 PostgreSQL-owned verified lexical candidate, proof and safe trace receipt."""
from .contracts import content_digest,load_json,canonical_json,validate_id
from .postgres_occurrence_queue import require,js,_KEYS
from .stand_live_lexical import lexical_proof,check_rule
from .parser_study import _witness
from .control_capacity import MAX_TASK_MODEL_CALLS
from .postgres_live_material import PreparedLexical

FORMAT='ares.pg.lexical-candidate/1'


class PostgreSQLLexicalCandidates:
    def __init__(self,queue):
        self.queue=queue
        self.session=queue.session
        self.key=queue.key

    def _row(self,db,observation,attempt):
        r=db.execute('SELECT * FROM p3_candidate WHERE '+_KEYS+' AND observation=%s AND attempt=%s',
                     (*self.key,observation,attempt)).fetchone()
        if r is None:return None
        b=load_json(r['body']);rule=load_json(r['rule'])
        require(b['format']==FORMAT and b['task_id']==r['task'] and b['operation_id']==r['operation'] and
                b['observation']==observation and b['attempt']==attempt and b['scope']==self.queue.scope and
                b['stream']==self.queue.stream and b['source']==self.queue.source and
                content_digest(b)==r['digest'] and content_digest(rule)==b['candidate_digest'] and
                b['proof']['capture_semantics_verified'] is False and b['trace']['witness_verified'] is True,'candidate_integrity')
        return b,rule

    def get(self,observation,attempt=1):
        self.queue._authorized('candidate_read')
        with self.session._native_occurrence_atomic() as db:
            row=self._row(db,validate_id(observation),attempt)
            return {'receipt':row[0],'rule':row[1]} if row else None

    def stage(self,prepared,operation,*,material,route,workflow,authorize):
        """Actual F03 success + independent lexical recomputation + F04 receipts.

        An exact durable readback is returned without reopening expired material.
        No raw/model response/observation data is persisted here.
        """
        self.queue._authorized('candidate_stage')
        require(authorize is True and isinstance(prepared,PreparedLexical) and
                prepared.control.queue.key==self.key and workflow.session is prepared.control.session and
                prepared.control.session._store is self.session._store,'candidate_authority')
        validate_id(operation)
        claim=prepared.claim;oid=claim['observation'];attempt=claim['attempt']
        with self.session._native_occurrence_atomic() as db:
            old=self._row(db,oid,attempt)
            if old:
                require(old[0]['operation_id']==operation and old[0]['claim_id']==claim['claim_id'],'operation_conflict')
                return old[0]
        prepared.current()
        domain=prepared.domain
        tid=prepared.task['task_id']
        task=self.session.get_task(tid)
        require(task['state']=='SUCCEEDED' and len(task['result_refs'])==1 and bool(task.get('evidence_refs')) and
                task['input_refs']==domain.task_inputs and task['goal_criteria']==domain.goal_criteria and
                not self.session.list_pending_effects(tid),'candidate_not_proved')
        candidate=task['result_refs'][0]
        rule=check_rule(domain.rule_for_candidate(tid,candidate))
        validation=domain.validate(task,candidate)
        require(validation.passed and list(validation.evidence_refs)==task['evidence_refs'],'validation_mismatch')
        proof=lexical_proof(prepared.runtime,self.queue.scope,self.queue.source,rule,domain._peers,
                            domain._training,domain._prior_rows)
        require(proof['passed'] and proof['capture_semantics_verified'] is False and
                proof['independent_controls_passed'] is False,'candidate_not_proved')
        cp=self.session.get_checkpoint(tid)['checkpoint']
        report=workflow.reconcile(tid)
        calls=report['calls']
        require(len(calls)==cp['model_calls'] and all(x['state']=='settled' for x in calls) and
                not report['pending_effects'] and 0<cp['model_calls']<=MAX_TASK_MODEL_CALLS,'candidate_unsettled')
        ref={'kind':'task','id':tid,'scope':self.queue.scope}
        witness=_witness(self.session,domain,material,route,ref,cp,history_limit=cp['model_calls'])
        safe_tools=[{'tool':row['tool'],'status':row['status'],**({'reason':row['reason']} if row['status']=='rejected' else {})}
                    for row in witness['tools']]
        # Live lexical candidates require the actual owner-approved PG egress
        # handoff ledger, not merely a settled generic/fake gateway receipt.
        with self.session._native_occurrence_atomic() as db:
            bound=db.execute('SELECT body,digest FROM provider_egress_binding WHERE scope=%s AND task_id=%s',
                             (self.key[0],tid)).fetchone()
            require(bound is not None,'provider_binding')
            binding=load_json(bound['body'])
            require(content_digest(binding)==bound['digest'] and binding['task_ref']==ref and
                    binding['route_ref']==route and binding['raw_manifest_digest']==claim['manifest_digest'] and
                    binding['origin_manifest_digest']==content_digest(prepared.manifest) and
                    binding['raw_source']==prepared.manifest['raw_source'],'provider_binding')
            rows=db.execute('''SELECT c.call_id,c.operation_id,c.state,h.body,h.digest
                FROM f04_call c LEFT JOIN provider_egress_handoff h ON h.scope=c.scope AND h.call_id=c.call_id
                WHERE c.scope=%s AND c.task_id=%s ORDER BY c.call_id''',(self.key[0],tid)).fetchall()
            require(len(rows)==len(calls) and [r['call_id'] for r in rows]==[x['call_id'] for x in calls],
                    'provider_receipt')
            handoffs=[]
            for row in rows:
                require(row['body'] is not None and row['state']=='settled','provider_receipt')
                handoff=load_json(row['body'])
                require(content_digest(handoff)==row['digest'] and handoff['task_id']==tid and
                        handoff['scope']==self.queue.scope and handoff['source']==self.queue.source and
                        handoff['call_id']==row['call_id'] and handoff['operation_id']==row['operation_id'] and
                        handoff['binding_digest']==bound['digest'] and handoff['policy_digest']==binding['policy_digest'],
                        'provider_receipt')
                handoffs.append({'call_id':row['call_id'],'digest':row['digest']})
        trace={'witness_verified':True,'witness_digest':content_digest(witness),'calls':calls,
               'model_calls':cp['model_calls'],'tool_calls':cp['tool_calls'],'tools':safe_tools,
               'possible_handoffs':len(handoffs),'handoff_refs':handoffs,'raw_trace_persisted':False}
        body={'format':FORMAT,'scope':self.queue.scope,'stream':self.queue.stream,'source':self.queue.source,
              'operator_id':self.queue.operator,'observation':oid,'attempt':attempt,'task_id':tid,'operation_id':operation,
              'claim_id':claim['claim_id'],'claim_revision':claim['revision'],'manifest_digest':claim['manifest_digest'],
              'manifest':prepared.manifest,'candidate_ref':candidate,'candidate_digest':content_digest(rule),
              'evidence_refs':task['evidence_refs'],'proof':proof,'trace':trace,
              'peers_digest':prepared._peers_digest,'prior_rows_digest':prepared._prior_digest,
              'publication_authority':False,'activation_authority':False}
        # Last local source/pin read outside PG lock; transaction below rechecks
        # exact business state and immutable claim. No network inside transaction.
        prepared.current()
        with self.session._native_occurrence_atomic() as db:
            prior=self._row(db,oid,attempt)
            if prior:
                require(prior[0]==body and prior[1]==rule,'operation_conflict')
                return prior[0]
            prepared.control._current(db,claim)
            binding=prepared.control._bound(db,claim)
            require(binding is not None and binding['task_id']==tid and self.session.get_task(tid)==task,
                    'candidate_binding')
            require(not self.session.list_pending_effects(tid),'candidate_unsettled')
            db.execute('INSERT INTO p3_candidate VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                       (*self.key,oid,attempt,tid,operation,js(body),content_digest(body),js(rule)))
            self.queue._update(db,claim,state='staged',reason='lexical_candidate_only')
        return body

    def finish_non_success(self,prepared,operation,*,workflow,authorize):
        """Close a known clean failed/cancelled task, otherwise keep uncertainty.

        Does not infer no effect from exception/lease expiry. Historical receipt
        is stable and no raw or private model result is stored.
        """
        self.queue._authorized('candidate_finish')
        require(authorize is True and isinstance(prepared,PreparedLexical) and
                prepared.control.queue.key==self.key and workflow.session is prepared.control.session and
                prepared.control.session._store is self.session._store,'candidate_authority')
        validate_id(operation)
        claim=prepared.claim;tid=prepared.task['task_id']
        request={'action':'p3_finish_non_success','claim_digest':content_digest(claim),'task_id':tid}
        with self.session._native_occurrence_atomic() as db:
            self.queue._cfg(db)
            def apply():
                row=db.execute('SELECT * FROM p1_job WHERE '+_KEYS+' AND observation=%s AND attempt=%s FOR UPDATE',
                               (*self.key,claim['observation'],claim['attempt'])).fetchone()
                require(row is not None,'claim')
                current=self.queue._job(row)
                require(current==claim,'claim_stale')
                binding=prepared.control._bound(db,claim)
                require(binding is not None and binding['task_id']==tid,'candidate_binding')
                report=workflow.reconcile(tid)
                task=self.session.get_task(tid)
                unresolved_handoff=db.execute('''SELECT 1 FROM provider_egress_handoff h JOIN f04_call c
                    ON c.scope=h.scope AND c.call_id=h.call_id WHERE c.scope=%s AND c.task_id=%s AND c.state<>'settled' LIMIT 1''',
                    (self.key[0],tid)).fetchone()
                clean=(task['state'] in ('WAIT_INPUT','BLOCKED','FAILED','CANCELLED') and
                       not report['pending_effects'] and not self.session.list_pending_effects(tid) and
                       unresolved_handoff is None and all(x['state'] in ('settled','released') for x in report['calls']))
                state='blocked' if clean else 'needs_reconcile'
                updated=self.queue._update(db,current,state=state,
                                           reason='claim_blocked' if clean else 'claim_requires_review')
                return {'job':updated,'task_id':tid,'task_state':task['state'],'calls':report['calls'],
                        'known_no_candidate':clean,'publication_authority':False}
            return self.queue._receipt(db,operation,request,apply)
