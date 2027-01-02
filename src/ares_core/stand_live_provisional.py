"""Owner-authorized provisional parser-only overlay; never semantic validation.

Persistence is local F02 candidate/overlay and F07 immutable preview. The
registry of independently reviewed rules is not given fabricated evidence.
Each publication is revalidated against latest peers under the owner lock.
"""
from .contracts import content_digest,load_json,digest_bytes,canonical_json
from .domains.rules import RuleSet,ref
from .stand_learning import js,need
from .stand_live_lexical import lexical_proof,check_rule
from .stand_live_raw_runner import LiveRawCandidateRunner
from .stand_parser_round import ParserRound,_preview,op
from .runtime_parser_overlay import active as runtime_active,export_active

FORMAT='ares.local.live-provisional-publication/1'
SCHEMA="""CREATE TABLE IF NOT EXISTS stand_live_provisional(scope TEXT NOT NULL,stream TEXT NOT NULL,source TEXT NOT NULL,operator_id TEXT NOT NULL,observation TEXT NOT NULL,attempt INTEGER NOT NULL,body TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(scope,stream,source,operator_id,observation,attempt))"""

class ProvisionalPublisher:
    def __init__(self,stand):
        self.stand=stand;self.runner=LiveRawCandidateRunner(stand);self.rounds=self.runner.rounds;self.session=stand.session;self.key=self.runner.key
        self.session.authorize('live.parser.provisional')
        with self.session.atomic() as db:db.execute(SCHEMA)
    def _row(self,db,oid,attempt):
        r=db.execute('SELECT body,digest FROM stand_live_provisional WHERE scope=? AND stream=? AND source=? AND operator_id=? AND observation=? AND attempt=?',(*self.key,oid,attempt)).fetchone()
        if r is None:return None
        v=load_json(r[0]);need(content_digest(v)==r[1] and v['format']==FORMAT and v['observation_id']==oid and v['attempt']==attempt and all(v[k]==x for k,x in self.runner.queue.identity.items()) and v['capture_semantics_verified'] is False,'live_provisional_integrity');return v
    def _record(self,db,body):
        db.execute('INSERT INTO stand_live_provisional VALUES(?,?,?,?,?,?,?,?)',(*self.key,body['observation_id'],body['attempt'],js(body),content_digest(body)))
        return body
    def _export(self,v):
        s=self.stand
        if v['state']!='provisional_published':return v
        operation=op(['live-provisional',v['pin']])
        with s.flow._tx():
            old=runtime_active(s.flow.db,canonical_json(s.scope),s.source)
            if old is not None:
                saved=s.flow.db.execute('SELECT body,digest FROM parser_preview_operation WHERE scope=? AND source=? AND operation=?',(canonical_json(s.scope),s.source,operation)).fetchone()
                if saved:
                    body=load_json(saved[0]);need(content_digest(body)==saved[1] and body['pin']==v['pin'],'live_provisional_export_receipt')
                    return {**v,'runtime_exported':True}
        if old is not None and old['pin']==v['pin']:return {**v,'runtime_exported':True}
        need(self.rounds.active_parser_pin()==v['pin'],'live_provisional_export_stale')
        expected=old['pin']['overlay_id'] if old else None
        if old is not None:need(v['pin']['previous_overlay_id']==expected,'live_provisional_export_order')
        export_active(s,expected_overlay_id=expected,operation_id=operation,authorize=True,authorize_provisional=True)
        return {**v,'runtime_exported':True}
    def publish(self,oid,attempt=1,*,authorize):
        need(authorize is True,'live_provisional_approval');s=self.stand
        with self.session.atomic() as db:old=self._row(db,oid,attempt)
        if old:return self._export(old)
        a=self.runner.artifact(oid,attempt,authorize=True);receipt=a['receipt'];rule=check_rule(a['rule'])
        need(receipt['proof']['capture_semantics_verified'] is False and receipt['candidate_digest']==content_digest(rule) and receipt['trace']['witness_verified'] is True and receipt['trace']['unsettled_calls']==0,'live_provisional_stage')
        task=self.session.get_task(receipt['task_id']);need(task['state']=='SUCCEEDED' and task['result_refs']==[receipt['candidate_ref']] and task.get('evidence_refs'),'live_provisional_task')
        current=self.rounds.active_parser_pin();record=self.rounds._overlay(current);need(current['baseline_pin']==receipt['previous_pin']['baseline_pin']==s.active_pin(),'live_provisional_baseline')
        common={'format':FORMAT,**self.runner.queue.identity,'observation_id':oid,'attempt':attempt,'candidate_digest':receipt['candidate_digest'],'task_id':receipt['task_id'],'previous_pin':current,'capture_semantics_verified':False,'independent_controls_passed':False}
        if receipt['proof']['provisional_eligible'] is not True:
            with self.session.atomic() as db:return self._record(db,{**common,'state':'blocked_not_eligible','pin':current,'parser':None,'proof':receipt['proof']})
        with self.session.atomic() as db:
            row=db.execute('SELECT body,digest FROM stand_live_raw_manifest WHERE scope=? AND source=? AND operator_id=? AND digest=?',(*self.runner.queue.raw.key,receipt['manifest_digest'])).fetchone()
            need(row is not None,'live_provisional_manifest')
            manifest=load_json(row[0]);need(content_digest(manifest)==row[1] and row[1]==receipt['manifest_digest'],'live_provisional_manifest')
            from .stand_learning import now
            if now()>=manifest['expires_at_epoch']:return self._record(db,{**common,'state':'blocked_material_expired','pin':current,'parser':None,'proof':None})
        need(not self.rounds._publication_busy(''),'live_provisional_reviewed_busy')
        # Refuse to skip a pending earlier provisional export.
        with s.flow._tx():runtime=runtime_active(s.flow.db,canonical_json(s.scope),s.source)
        if record.get('provisional_rules'):need(runtime is not None and runtime['pin']==current,'live_provisional_pending_export')
        b=self.runner.queue.raw.binding(receipt['manifest_digest']);m=b['manifest'];training=self.runner.queue.raw.training(receipt['manifest_digest'],provider_policy_digest=receipt['provider_policy_digest'],authorize=True)
        need(m['observation_id']==oid and m['attempt']==attempt and digest_bytes(training[0].encode())==m['input_digest'],'live_provisional_material')
        prior=s.bundles.evidence(current['baseline_pin'])['examples'];prior_rows=[r['raw'] for r in prior if r['source']==s.source]
        peers=[check_rule(x) for x in record['rules']['parsers']]
        inputs=[{'scope':s.scope,'source':s.source,'observation_id':oid,'raw':x} for x in training]
        actual=_preview(s,record['rules'],inputs);candidate=_preview(s,{'parsers':[rule]},inputs)
        if any(x['outcome']!='unknown_format' for x in actual):
            matched=[x for x in peers if actual[0].get('parser')==ref(x)]
            ok=(len(matched)==1 and all(x['outcome']=='unique_match' and x['parser']==ref(matched[0]) for x in actual) and all(x['outcome']=='unique_match' and x['parser']==ref(rule) for x in candidate) and matched[0]['capture_schema']==rule['capture_schema'] and all(x['captures']==y['captures'] for x,y in zip(actual,candidate)))
            proof=lexical_proof(s.runtime.binary,s.scope,s.source,matched[0],[x for x in peers if ref(x)!=ref(matched[0])],training,prior_rows) if ok else None
            if proof and proof['provisional_eligible']:
                v={**common,'state':'reused_existing_lexical','pin':current,'parser':ref(matched[0]),'proof':proof}
            else:v={**common,'state':'blocked_conflict','pin':current,'parser':None,'proof':proof}
            with self.session.atomic() as db:return self._record(db,v)
        proof=lexical_proof(s.runtime.binary,s.scope,s.source,rule,peers,training,prior_rows)
        if not proof['provisional_eligible'] or any(x['id']==rule['id'] for x in peers):
            with self.session.atomic() as db:return self._record(db,{**common,'state':'blocked_conflict','pin':current,'parser':None,'proof':proof})
        # All prior independently reviewed parser controls remain valid too.
        if not self.rounds._prior_controls(current,rule,peers)['passed']:
            with self.session.atomic() as db:return self._record(db,{**common,'state':'blocked_conflict','pin':current,'parser':None,'proof':proof})
        merged=self.rounds.active_parser_rules();merged['parsers'].append(rule);merged=RuleSet.from_dict(merged).to_dict()
        pin,artifact=self.rounds._pin(current['baseline_pin'],merged,current['overlay_id'])
        pending=[*record.get('provisional_rules',[]),{'parser':ref(rule),'candidate_digest':receipt['candidate_digest'],'task_id':receipt['task_id'],'proof_digest':content_digest(proof),'capture_semantics_verified':False}]
        overlay={'pin':pin,'rules':merged,'artifact':artifact,'rule_refs':record['rule_refs'],'closure':record['closure'],'proof':proof,'provisional_rules':pending}
        v={**common,'state':'provisional_published','pin':pin,'parser':ref(rule),'proof':proof}
        with self.session.atomic() as db:
            previous=db.execute('SELECT overlay_id FROM stand_parser_overlay_active WHERE scope=? AND source=? AND operator_id=?',self.rounds.key).fetchone()
            need((previous is None and current['previous_overlay_id'] is None) or (previous is not None and previous[0]==current['overlay_id']),'live_provisional_cas')
            db.execute('INSERT INTO stand_parser_overlays VALUES(?,?,?,?,?,?)',(*self.rounds.key,pin['overlay_id'],js(overlay),content_digest(overlay)))
            db.execute('INSERT INTO stand_parser_overlay_active VALUES(?,?,?,?) ON CONFLICT(scope,source,operator_id) DO UPDATE SET overlay_id=excluded.overlay_id',(*self.rounds.key,pin['overlay_id']))
            self._record(db,v)
        return self._export(v)
