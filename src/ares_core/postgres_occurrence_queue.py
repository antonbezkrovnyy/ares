"""P1 native PostgreSQL claim-only repository. Explicit trusted snapshot import.

No RuntimeStand, raw data, provider admission or execution. Imported manifest
references are metadata, NOT authorization to access material. F02/F04/K06
share the same PostgreSQL transaction lock; no separate queue connection.
"""
from uuid import uuid4
import re
from .contracts import canonical_json, content_digest, load_json, validate_id, MAX_INT
from .postgres import _PostgreSQLSession
from .research_reconcile import _MODE_FIELDS, _OCCURRENCE_FORMAT, _OCCURRENCE_MODE
from .state import StateError
from .stand_learning import now
from .runtime_live_origin import CLASSES
from .live_raw_contract import CATEGORY, check_source
from .domains.rules import MAX_INPUT_BYTES, version

_MODE = 'ares.p1.occurrence-policy/1'
_D = re.compile(r'[0-9a-f]{64}\Z')
_TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,95}\Z')
_KEYS = "scope=%s AND stream=%s AND source=%s AND operator_id=%s"


def require(ok, code):
    if not ok:
        raise StateError('occurrence.' + code)


def pos(value):
    return type(value) is int and 0 < value <= MAX_INT


def digest(value):
    return isinstance(value, str) and _D.fullmatch(value) is not None


def js(value):
    return canonical_json(value).decode()


class PostgreSQLOccurrenceQueue:
    def __init__(self, session, stream, source, operator_id, *, clock=now):
        require(isinstance(session, _PostgreSQLSession), 'backend')
        require(isinstance(source, str) and _TOKEN.fullmatch(source), 'source')
        self.session = session
        self.scope = session.scope
        self.stream, self.operator = validate_id(stream), validate_id(operator_id)
        self.source = source
        self.key = (session.scope_key, self.stream, self.source, self.operator)
        self.clock = clock

    def _authorized(self, action):
        self.session.require_role('owner')
        require(self.session.principal_id == self.operator, 'operator')
        self.session.authorize('occurrence.' + action)

    def _now(self):
        value = self.clock()
        require(pos(value), 'clock')
        return value

    def _cfg(self, db):
        row = db.execute('SELECT * FROM p1_queue WHERE ' + _KEYS + ' FOR UPDATE', self.key).fetchone()
        require(row is not None, 'policy_missing')
        body = load_json(row['body'])
        require(content_digest(body) == row['digest'], 'integrity')
        return body, row

    def install(self, mode, *, queue_policy_digest, raw_policy_digest, provider_policy_digest,
                max_jobs, max_parallel, expires, authorize):
        self._authorized('install')
        require(authorize is True, 'approval')
        require(type(mode) is dict and set(mode) == _MODE_FIELDS and
                mode['format'] == _OCCURRENCE_FORMAT and mode['identity_mode'] == _OCCURRENCE_MODE and
                (mode['scope'], mode['stream_id'], mode['source'], mode['operator_id']) ==
                (self.scope, self.stream, self.source, self.operator) and
                all(digest(mode[k]) for k in ('origin_policy_digest','collector_config_sha256')) and
                validate_id(mode['generation_id']) and mode['classification'] in CLASSES,
                'mode')
        require(all(digest(x) for x in (queue_policy_digest, raw_policy_digest, provider_policy_digest)) and
                pos(max_jobs) and pos(max_parallel) and max_parallel <= max_jobs and
                pos(expires) and expires > self._now(), 'policy')
        md = content_digest(mode)
        p = dict(format=_MODE, mode_digest=md, queue_policy_digest=queue_policy_digest,
                 raw_policy_digest=raw_policy_digest, provider_policy_digest=provider_policy_digest,
                 max_jobs=max_jobs, max_parallel=max_parallel, expires=expires)
        with self.session._native_occurrence_atomic() as db:
            prior = db.execute('SELECT body,digest FROM k06_source_mode WHERE scope=%s AND stream=%s AND source=%s',
                               self.key[:3]).fetchone()
            if prior:
                require(prior['body'] == js(mode) and prior['digest'] == md, 'mode_conflict')
            else:
                require(db.execute('SELECT 1 FROM k06_cursors WHERE scope=%s AND stream=%s AND source=%s',
                                   self.key[:3]).fetchone() is None and
                        db.execute("SELECT 1 FROM k06_feedback WHERE scope=%s AND origin::jsonb->>'stream_id'=%s AND origin::jsonb->>'source'=%s LIMIT 1",
                                   self.key[:3]).fetchone() is None, 'fresh_required')
                db.execute('INSERT INTO k06_source_mode VALUES (%s,%s,%s,%s,%s)', (*self.key[:3], js(mode), md))
            db.execute('INSERT INTO p1_queue(scope,stream,source,operator_id,body,digest) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING',
                       (*self.key, js(p), content_digest(p)))
            current, row = self._cfg(db)
            require(current == p and not row['revoked'], 'policy_conflict')
        return self.status()

    def _active(self, cfg, row):
        require(not row['revoked'] and self._now() < cfg['expires'], 'inactive')

    def _job(self, row):
        body = load_json(row['body'])
        require(content_digest(body) == row['digest'] and
                (body['observation'], body['attempt'],body['first_seq'],body['expires'],body['revision'],body['state'],body['lease_until']) ==
                tuple(row[k] for k in ('observation','attempt','first_seq','expires','revision','state','lease_until')), 'integrity')
        return body

    def _update(self, db, body, **change):
        new = {**body, **change, 'revision':body['revision'] + 1}
        changed = db.execute('UPDATE p1_job SET state=%s, revision=%s, body=%s, digest=%s, lease_until=%s WHERE ' + _KEYS +
                             ' AND observation=%s AND attempt=%s AND revision=%s AND digest=%s',
                             (new['state'],new['revision'],js(new),content_digest(new),new['lease_until'],*self.key,body['observation'],
                              body['attempt'],body['revision'],content_digest(body))).rowcount
        require(changed == 1, 'claim_conflict')
        return new

    def import_committed(self, *, previous_cursor, sequence, manifest, manifest_digest, feedback_id, feedback_origin,
                         authorize):
        """One ordered receipt from an authoritative offline snapshot. Exact repeat only.

        Caller must supply the next actual manifest row from a quiesced source,
        not an arbitrary producer assertion; no network or sqlite access here.
        """
        self._authorized('import')
        require(authorize is True and type(previous_cursor) is int and pos(sequence) and 0 <= previous_cursor < sequence and digest(manifest_digest), 'import')
        fid = validate_id(feedback_id)
        require(type(manifest) is dict and set(manifest) == {
            'format','scope','source','operator_id','runtime_stream_id','classification','raw_source',
            'source_policy_digest','provider_policy_digest','observation_id','attempt','origin_digest',
            'input_digest','feedback_digest','pin','expires_at_epoch','input_bytes','raw_persisted_here'},
            'manifest')
        require(content_digest(manifest) == manifest_digest and manifest['raw_persisted_here'] is False
                and (manifest['scope'],manifest['runtime_stream_id'],manifest['source'],manifest['operator_id']) ==
                (self.scope,self.stream,self.source,self.operator) and manifest['attempt'] == 1
                and pos(manifest['expires_at_epoch']) and pos(manifest['input_bytes']) and manifest['input_bytes']<=MAX_INPUT_BYTES
                and manifest['format']=='ares.local.live-raw.manifest/1' and manifest['classification']==CATEGORY
                and all(digest(manifest[k]) for k in ('origin_digest','input_digest','feedback_digest')), 'manifest')
        pin=manifest['pin']
        require(type(pin) is dict and set(pin)=={'scope','source_id','bundle_id','artifact_digest','runtime_version'} and
                pin['scope']==self.scope and pin['source_id']==self.source and digest(pin['bundle_id']) and
                digest(pin['artifact_digest']) and version(pin['runtime_version']),'pin')
        source = check_source(manifest['raw_source'])
        require((source['scope'],source['source'],source['operator_id'],source['runtime_stream_id']) ==
                (self.scope,self.source,self.operator,self.stream) and manifest['expires_at_epoch'] <= source['expires_at_epoch'], 'binding')
        # Verify exact original K06 occurrence identity, never synthesize from a model summary.
        oid = validate_id(manifest['observation_id'])
        require(type(feedback_origin) is dict and set(feedback_origin) == {
            'scope','stream_id','source','pin','outcome','input_digest','diagnostics_digest','matches_digest',
            'identity_mode','mode_digest','observation_id','attempt'}, 'feedback')
        require(all(digest(feedback_origin[k]) for k in ('diagnostics_digest','matches_digest','input_digest','mode_digest')),'feedback')
        fp = content_digest(feedback_origin)
        ref = {'entity':{'scope':self.scope,'kind':'runtime_feedback','id':fid},'revision':1,'content_digest':fp}
        require(content_digest(ref) == manifest['feedback_digest'] and
                (feedback_origin['scope'],feedback_origin['stream_id'],feedback_origin['source'],
                 feedback_origin['observation_id'],feedback_origin['attempt'],feedback_origin['outcome'],
                 feedback_origin['identity_mode'],feedback_origin['input_digest'],feedback_origin['pin']) ==
                (self.scope,self.stream,self.source,oid,1,'unknown_format',_OCCURRENCE_MODE,manifest['input_digest'],{k:pin[k] for k in ('scope','source_id','bundle_id','artifact_digest')}),
                'feedback')
        with self.session._native_occurrence_atomic() as db:
            cfg,row = self._cfg(db)
            self._active(cfg,row)
            mode_row=db.execute('SELECT body,digest FROM k06_source_mode WHERE scope=%s AND stream=%s AND source=%s',self.key[:3]).fetchone()
            require(mode_row is not None,'mode')
            mode=load_json(mode_row['body'])
            require(content_digest(mode)==cfg['mode_digest']==mode_row['digest'] and
                    all(mode[k]==source[k] for k in ('generation_id','classification','collector_config_sha256','origin_policy_digest')), 'binding')
            require(feedback_origin['mode_digest'] == cfg['mode_digest'] and
                    manifest['source_policy_digest'] == cfg['raw_policy_digest'] and
                    manifest['provider_policy_digest'] == cfg['provider_policy_digest'], 'binding')
            # Store only bounded IDs, digests and deadline, never manifest/material bytes.
            expires = min(manifest['expires_at_epoch'],cfg['expires'])
            same = db.execute('SELECT * FROM p1_job WHERE '+_KEYS+' AND first_seq=%s', (*self.key,sequence)).fetchone()
            if same:
                value = self._job(same)
                require(value['manifest_digest'] == manifest_digest and value['feedback_id'] == fid
                        and value['observation'] == oid and value['previous_cursor'] == previous_cursor, 'import_conflict')
                return value
            require(row['cursor'] == previous_cursor, 'cursor_conflict')
            require(db.execute('SELECT 1 FROM p1_job WHERE '+_KEYS+' AND observation=%s AND attempt=1',
                               (*self.key,oid)).fetchone() is None, 'import_conflict')
            state = 'expired' if self._now() >= expires else 'queued'
            used = db.execute("SELECT count(*) FROM p1_job WHERE "+_KEYS+" AND state IN ('queued','claimed','needs_reconcile')", self.key).fetchone()[0]
            if state == 'queued' and used >= cfg['max_jobs']:
                return None
            db.execute('INSERT INTO k06_feedback VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING',(self.key[0],fid,fp,js(feedback_origin)))
            known = db.execute('SELECT fingerprint,origin FROM k06_feedback WHERE scope=%s AND id=%s',(self.key[0],fid)).fetchone()
            require(known is not None and tuple(known) == (fp,js(feedback_origin)), 'feedback_conflict')
            db.execute('INSERT INTO k06_occurrences VALUES (%s,%s,%s,1,%s,NULL) ON CONFLICT DO NOTHING',(*self.key[:2],oid,fid))
            known = db.execute('SELECT feedback,resolution FROM k06_occurrences WHERE scope=%s AND stream=%s AND observation=%s AND revision=1',(*self.key[:2],oid)).fetchone()
            require(known is not None and tuple(known) == (fid,None), 'feedback_conflict')
            body=dict(observation=oid,attempt=1,first_seq=sequence,previous_cursor=previous_cursor,
                      expires=expires,revision=1,state=state,manifest_digest=manifest_digest,feedback_id=fid,
                      policy_digest=row['digest'],claim_id=None,lease_until=None,reason='manifest_expired' if state=='expired' else None)
            db.execute('INSERT INTO p1_job VALUES (%s,%s,%s,%s,%s,1,%s,%s,1,%s,%s,%s,NULL)',
                       (*self.key,oid,sequence,expires,state,js(body),content_digest(body)))
            db.execute('UPDATE p1_queue SET cursor=%s WHERE '+_KEYS,(sequence,*self.key))
            return body

    def _receipt(self, db, operation, request, apply):
        op = validate_id(operation)
        d = content_digest(request)
        row = db.execute('SELECT request_digest,body,digest FROM p1_receipt WHERE '+_KEYS+' AND operation=%s',
                         (*self.key,op)).fetchone()
        if row:
            require(row['request_digest'] == d, 'operation_conflict')
            result = load_json(row['body'])
            require(content_digest(result) == row['digest'], 'integrity')
            return result
        result = apply()
        db.execute('INSERT INTO p1_receipt VALUES (%s,%s,%s,%s,%s,%s,%s,%s)',
                   (*self.key,op,d,js(result),content_digest(result)))
        return result

    def claim(self, operation, *, lease_seconds, authorize):
        self._authorized('claim')
        require(authorize is True and pos(lease_seconds), 'approval')
        with self.session._native_occurrence_atomic() as db:
            cfg,row = self._cfg(db)
            def apply():
                self._active(cfg,row)
                now_ = self._now()
                # Expired claims are uncertain, never silently requeued.
                for old in db.execute("SELECT * FROM p1_job WHERE "+_KEYS+" AND state IN ('queued','claimed') AND (expires<=%s OR lease_until<=%s) ORDER BY first_seq LIMIT 128",(*self.key,now_,now_)).fetchall():
                    b=self._job(old)
                    if b['state']=='claimed' and min(b['lease_until'],b['expires'])<=now_:
                        self._update(db,b,state='needs_reconcile',reason='lease_or_material_expired')
                    elif b['state']=='queued':
                        self._update(db,b,state='expired',reason='manifest_expired')
                n = db.execute("SELECT count(*) FROM p1_job WHERE "+_KEYS+" AND state IN ('claimed','needs_reconcile')",self.key).fetchone()[0]
                if n >= cfg['max_parallel']:
                    return None
                r=db.execute("SELECT * FROM p1_job WHERE "+_KEYS+" AND state='queued' AND expires>%s ORDER BY expires,first_seq LIMIT 1 FOR UPDATE SKIP LOCKED",(*self.key,now_)).fetchone()
                if not r:
                    return None
                return self._update(db,self._job(r),state='claimed',claim_id=str(uuid4()),
                                    lease_until=min(now_+lease_seconds,r['expires']))
            # Historical receipt is not a renewed claim or authority to access material.
            return self._receipt(db,operation,{'action':'claim','lease_seconds':lease_seconds},apply)

    def close(self, operation, *, observation, claim_id, revision, authorize):
        self._authorized('close')
        require(authorize is True and pos(revision),'approval')
        validate_id(observation);validate_id(claim_id)
        with self.session._native_occurrence_atomic() as db:
            self._cfg(db)
            def apply():
                r=db.execute('SELECT * FROM p1_job WHERE '+_KEYS+' AND observation=%s AND attempt=1 FOR UPDATE',(*self.key,observation)).fetchone()
                require(r is not None,'missing')
                b=self._job(r)
                require(b['state']=='claimed' and b['claim_id']==claim_id and b['revision']==revision,'claim_conflict')
                return self._update(db,b,state='needs_reconcile',reason='claim_requires_review')
            return self._receipt(db,operation,dict(action='close',observation=observation,claim_id=claim_id,revision=revision),apply)

    def revoke(self, *, authorize):
        self._authorized('revoke')
        require(authorize is True,'approval')
        with self.session._native_occurrence_atomic() as db:
            self._cfg(db)
            db.execute('UPDATE p1_queue SET revoked=TRUE WHERE '+_KEYS,self.key)

    def status(self):
        self._authorized('status')
        with self.session._native_occurrence_atomic() as db:
            cfg,row=self._cfg(db)
            counts=dict(db.execute('SELECT state,count(*) FROM p1_job WHERE '+_KEYS+' GROUP BY state',self.key).fetchall())
            return {'cursor':row['cursor'],'revoked':row['revoked'],'active':not row['revoked'] and self._now()<cfg['expires'],
                    'counts':counts,'claim_only':True,'provider_handoffs':0}
