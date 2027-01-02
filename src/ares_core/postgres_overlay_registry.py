"""Authoritative PG provisional overlay and monotonic F07 export metadata.

Candidate rules remain lexical/provisional, not independently accepted K01.
Only the control publisher writes these business tables. F07 consumes an
immutable full artifact file in its own local projection; no PG per event.
"""
import os
from pathlib import Path
from uuid import uuid4

from .contracts import canonical_json,content_digest,load_json,validate_id,MAX_WIRE_BYTES
from .postgres_occurrence_queue import require,js,_KEYS
from .postgres_control_binding import local_marker
from .postgres_lexical_candidate import PostgreSQLLexicalCandidates
from .compiler import compile_parser_preview
from .domains.rules import RuleSet,ref
from .stand_live_lexical import lexical_proof,check_rule,_rows
from .f07_pilot import RustRuntime

CACHE='pg-parser-overlay.json'
CACHE_FORMAT='ares.pg.parser-overlay-cache/1'
OVERLAY_FORMAT='ares.pg.provisional-overlay/1'
PUBLICATION_FORMAT='ares.pg.provisional-publication/1'


def pin_for(baseline,rules,previous):
    artifact=compile_parser_preview(rules['parsers'],parser_components=rules.get('parser_components'))
    pin={'format':'ares.local.parser-overlay.pin/1.0.0','baseline_pin':baseline,'scope':baseline['scope'],
         'source_id':baseline['source_id'],'previous_overlay_id':previous,'rules_digest':artifact['rules_digest'],
         'artifact_digest':artifact['artifact_digest']}
    return {**pin,'overlay_id':content_digest(pin)},artifact


def _overlay(db,q,oid):
    row=db.execute('SELECT generation,body,digest FROM p3_overlay WHERE '+_KEYS+' AND overlay_id=%s',(*q.key,oid)).fetchone()
    require(row is not None,'overlay_missing')
    body=load_json(row['body'])
    require(body['format']==OVERLAY_FORMAT and body['generation']==row['generation'] and body['pin']['overlay_id']==oid
            and body['pin']['scope']==q.scope and body['pin']['source_id']==q.source and
            content_digest(body)==row['digest'] and
            content_digest({k:v for k,v in body['pin'].items() if k!='overlay_id'})==oid and
            body['pin']['artifact_digest']==body['artifact']['artifact_digest'] and
            body['pin']['rules_digest']==body['artifact']['rules_digest'],'overlay_integrity')
    return body


def active_overlay(q):
    q._authorized('overlay_read')
    with q.session._native_occurrence_atomic() as db:
        head=db.execute('SELECT generation,overlay_id,digest FROM p3_overlay_head WHERE '+_KEYS,q.key).fetchone()
        if head is None:return None
        record=_overlay(db,q,head['overlay_id'])
        require(record['generation']==head['generation'] and content_digest(record)==head['digest'],'overlay_integrity')
        return record


def is_overlay(q,oid):
    q._authorized('overlay_read')
    with q.session._native_occurrence_atomic() as db:
        row=db.execute('SELECT 1 FROM p3_overlay WHERE '+_KEYS+' AND overlay_id=%s',(*q.key,oid)).fetchone()
        if row:_overlay(db,q,oid)
        return bool(row)


class PostgreSQLProvisionalPublisher:
    def __init__(self,queue):
        self.queue=queue;self.session=queue.session;self.key=queue.key
        self.candidates=PostgreSQLLexicalCandidates(queue)

    def _receipt(self,db,oid,attempt):
        row=db.execute('SELECT operation,body,digest FROM p3_publication WHERE '+_KEYS+' AND observation=%s AND attempt=%s',
                       (*self.key,oid,attempt)).fetchone()
        if row is None:return None
        body=load_json(row['body'])
        require(body['format']==PUBLICATION_FORMAT and body['operation_id']==row['operation']
                and content_digest(body)==row['digest'],'publication_integrity')
        return body

    def publish(self,root,store,observation,operation,*,runtime=None,authorize):
        """Revalidate staged candidate against the actual latest PG peer set.

        Native checks and raw reads are outside PG locks. CAS current head after
        checks. A receipt says PG publication, not that F07 has applied cache.
        """
        from .postgres_live_material import _read_material
        self.queue._authorized('overlay_publish')
        require(authorize is True and store is self.session._store,'publication_authority')
        oid=validate_id(observation);validate_id(operation)
        with self.session._native_occurrence_atomic() as db:
            prior=self._receipt(db,oid,1)
            if prior:
                require(prior['operation_id']==operation,'operation_conflict')
                # Exact prior publication from before migration011 can become
                # a pending review seed without reopening source material.
                from .postgres_independent_evidence import seed_publication
                candidate=self.candidates._row(db,oid,1);require(candidate is not None,'candidate_missing')
                seed_publication(db,self.queue,prior,candidate[0])
                return prior
            candidate=self.candidates._row(db,oid,1)
            require(candidate is not None,'candidate_missing')
            b,rule=candidate
            job=db.execute('SELECT * FROM p1_job WHERE '+_KEYS+' AND observation=%s AND attempt=1',(*self.key,oid)).fetchone()
            require(job is not None,'job_missing')
            staged=self.queue._job(job)
            require(staged['state']=='staged' and staged['manifest_digest']==b['manifest_digest'] and
                    staged['claim_id']==b['claim_id'],'candidate_binding')
        base=active_overlay(self.queue)
        # Re-read current retained evidence with a staged (not lease) fence.
        d,q,m,_,raw,rules,prior_rows,binary=_read_material(root,store,staged,runtime=runtime,
                                                           expected_state='staged',require_unknown=False)
        require(m==b['manifest'],'manifest_changed')
        # The source material port pins actual current peers; this pre-check
        # makes stale overlay read an explicit conflict.
        if base:
            require(content_digest(rules)==content_digest(base['rules']),'overlay_changed')
        base_pin=base['pin'] if base else pin_for(m['pin'],rules,None)[0]
        if base:
            require(base_pin['baseline_pin']==m['pin'],'baseline_changed')
        native=RustRuntime(binary,isolated_environment=True);peers=[check_rule(x) for x in rules['parsers']]
        proof=None;overlay=None;selected=None
        if b['proof']['provisional_eligible'] is not True:
            state='blocked_not_eligible'
        else:
            current=_rows(native,peers,q.scope,q.source,[raw])[0]
            candidate_only=_rows(native,[rule],q.scope,q.source,[raw])[0]
            if current['outcome']!='unknown_format':
                matched=[x for x in peers if current.get('parser')==ref(x)]
                if (len(matched)==1 and current['outcome']=='unique_match' and
                    candidate_only['outcome']=='unique_match' and candidate_only.get('parser')==ref(rule) and
                    matched[0]['capture_schema']==rule['capture_schema'] and current['captures']==candidate_only['captures']):
                    proof=lexical_proof(binary,q.scope,q.source,matched[0],[x for x in peers if ref(x)!=ref(matched[0])],[raw],prior_rows)
                state='reused_existing_lexical' if proof and proof['provisional_eligible'] else 'blocked_conflict'
                if state=='reused_existing_lexical':selected=ref(matched[0])
            else:
                proof=lexical_proof(binary,q.scope,q.source,rule,peers,[raw],prior_rows)
                if not proof['provisional_eligible'] or any(x['id']==rule['id'] for x in peers):
                    state='blocked_conflict'
                else:
                    merged=dict(rules);merged['parsers']=[*rules['parsers'],rule]
                    merged=RuleSet.from_dict(merged).to_dict()
                    pin,artifact=pin_for(m['pin'],merged,base_pin['overlay_id'])
                    require(native._call('parse-preview',artifact,[])==[],'artifact')
                    overlay={'format':OVERLAY_FORMAT,'generation':(base['generation'] if base else 0)+1,
                             'pin':pin,'rules':merged,'artifact':artifact,
                             'provisional_rules':[*(base['provisional_rules'] if base else []),
                                {'parser':ref(rule),'candidate_digest':b['candidate_digest'],'task_id':b['task_id'],
                                 'proof_digest':content_digest(proof),'capture_semantics_verified':False}]}
                    require(len(canonical_json(overlay))<=MAX_WIRE_BYTES,'overlay_limit')
                    state='provisional_published';selected=ref(rule)
        # A fresh source check before transaction still does not grant egress.
        _read_material(root,store,staged,runtime=binary,expected_state='staged',require_unknown=False)
        body={'format':PUBLICATION_FORMAT,'scope':q.scope,'stream':q.stream,'source':q.source,
              'operator_id':q.operator,'observation':oid,'attempt':1,'operation_id':operation,
              'candidate_digest':b['candidate_digest'],'task_id':b['task_id'],'state':state,
              'previous_pin':base_pin,'pin':overlay['pin'] if overlay else base_pin,'parser':selected,'proof':proof,
              'capture_semantics_verified':False,'independent_controls_passed':False,
              'normalization_authority':False,'runtime_exported':False}
        with self.session._native_occurrence_atomic() as db:
            # Publication is one PG business effect. No native execution in tx.
            old=self._receipt(db,oid,1)
            if old:
                require(old['operation_id']==operation,'operation_conflict')
                return old
            head=db.execute('SELECT generation,overlay_id,digest FROM p3_overlay_head WHERE '+_KEYS+' FOR UPDATE',self.key).fetchone()
            require((head is None)==(base is None),'overlay_changed')
            if head:
                require(tuple(head)==(base['generation'],base['pin']['overlay_id'],content_digest(base)),'overlay_changed')
            if overlay:
                if head:
                    exported=db.execute('SELECT state FROM p3_export WHERE '+_KEYS+' AND generation=%s',
                                        (*self.key,head['generation'])).fetchone()
                    require(exported is not None and exported[0]=='exported','prior_export_pending')
                generation=overlay['generation'];pin=overlay['pin'];digest=content_digest(overlay)
                db.execute('INSERT INTO p3_overlay VALUES (%s,%s,%s,%s,%s,%s,%s,%s)',
                           (*self.key,generation,pin['overlay_id'],js(overlay),digest))
                db.execute('INSERT INTO p3_overlay_head VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(scope,stream,source,operator_id) DO UPDATE SET generation=excluded.generation,overlay_id=excluded.overlay_id,digest=excluded.digest',
                           (*self.key,generation,pin['overlay_id'],digest))
                db.execute('INSERT INTO p3_export VALUES (%s,%s,%s,%s,%s,%s,%s,%s)',
                           (*self.key,generation,pin['overlay_id'],'pending',digest))
            db.execute('INSERT INTO p3_publication VALUES (%s,%s,%s,%s,%s,1,%s,%s,%s)',
                       (*self.key,oid,operation,js(body),content_digest(body)))
            from .postgres_independent_evidence import seed_publication
            seed_publication(db,self.queue,body,b)
        return body

    def export(self,root,*,authorize):
        """Idempotent local artifact handoff. PG remains authoritative."""
        from .runtime_stand import _owned_file,_private_dir,_read_json
        self.queue._authorized('overlay_export')
        require(authorize is True,'export_approval')
        root=_private_dir(Path(root).absolute())
        marker=local_marker(root)
        require((marker['scope'],marker['runtime_stream_id'],marker['source'],marker['operator_id'])==
                (self.queue.scope,self.queue.stream,self.queue.source,self.queue.operator),'binding')
        with self.session._native_occurrence_atomic() as db:
            # Hold short shared PG lock during bounded local atomic file replace,
            # preventing old generation overwrite by a competing exporter.
            head=db.execute('SELECT generation,overlay_id,digest FROM p3_overlay_head WHERE '+_KEYS+' FOR UPDATE',self.key).fetchone()
            require(head is not None,'overlay_missing')
            record=_overlay(db,self.queue,head['overlay_id'])
            require(head['digest']==content_digest(record),'overlay_integrity')
            pending=db.execute('SELECT state,digest FROM p3_export WHERE '+_KEYS+' AND generation=%s',
                               (*self.key,head['generation'])).fetchone()
            require(pending is not None and pending['digest']==head['digest'],'export_missing')
            content={'format':CACHE_FORMAT,'binding_digest':content_digest(marker),'generation':head['generation'],
                     'overlay':{'pin':record['pin'],'artifact':record['artifact'],'provisional':True}}
            doc={'body':content,'digest':content_digest(content)}
            wire=canonical_json(doc)
            require(len(wire)<=MAX_WIRE_BYTES,'overlay_limit')
            path=root/CACHE
            if os.path.lexists(path):
                old=_read_json(path,MAX_WIRE_BYTES,private=True)
                require(set(old)=={'body','digest'} and content_digest(old['body'])==old['digest'] and
                        old['body']['binding_digest']==content['binding_digest'] and old['body']['generation']<=content['generation'],
                        'export_conflict')
                if old['body']['generation']==content['generation']:require(old==doc,'export_conflict')
            else:old=None
            if old!=doc:
                tmp=root/('.pg-overlay-'+str(uuid4())+'.tmp')
                fd=_owned_file(tmp,create=True)
                with os.fdopen(fd,'wb') as f:f.write(wire);f.flush();os.fsync(f.fileno())
                os.replace(tmp,path)
                fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
                try:os.fsync(fd)
                finally:os.close(fd)
            readback=_read_json(path,MAX_WIRE_BYTES,private=True)
            require(readback==doc,'export_readback')
            db.execute("UPDATE p3_export SET state='exported' WHERE "+_KEYS+" AND generation=%s AND digest=%s",
                       (*self.key,head['generation'],head['digest']))
            return {'state':'exported','generation':head['generation'],'overlay_id':record['pin']['overlay_id'],
                    'content_digest':doc['digest'],'runtime_applied':False}
