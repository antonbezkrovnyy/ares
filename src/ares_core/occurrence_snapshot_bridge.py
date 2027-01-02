"""Temporary owner-local P1 capture from a quiesced stand.

This is not a full migration, transfer of material, or background dual writer.
The old local worker must stay stopped. A stand with historical local queue
jobs requires the later full migration, rather than silently requeueing them.
"""
from .contracts import content_digest, load_json
from .postgres_occurrence_queue import require
from .stand_live_parser_queue import OccurrenceQueue


def capture_page(stand, *, after, limit, authorize):
    require(authorize is True and type(after) is int and after >= 0 and
            type(limit) is int and 1 <= limit <= 128, 'approval')
    q = OccurrenceQueue(stand)  # acquires no extra lock; requires existing owner lock
    with stand.session.atomic() as db:
        cfg = q._policy(db)
        require(cfg is not None and q._active(cfg), 'policy_missing')
        require(db.execute('SELECT 1 FROM stand_live_parser_job WHERE scope=? AND stream=? AND source=? AND operator_id=? LIMIT 1',q.key).fetchone() is None,
                'local_jobs_require_full_migration')
        mode = q._mode()
        p = cfg[0]
        require(p['source_mode_digest'] == content_digest(mode), 'binding')
        rows = db.execute('SELECT rowid,body,digest FROM stand_live_raw_manifest WHERE scope=? AND source=? AND operator_id=? AND rowid>? ORDER BY rowid LIMIT ?',
                          (*q.raw.key,after,limit)).fetchall()
        docs = []
        cursor = after
        for row in rows:
            m = load_json(row['body'])
            require(content_digest(m)==row['digest'], 'integrity')
            f = stand.feedback(m['observation_id'],m['attempt'])
            ref = f['feedback_ref']
            require(f['owner_domain']=='parser' and f['outcome']=='unknown_format' and
                    f['resolution'] is None and f['task_ref'] is None and content_digest(ref)==m['feedback_digest'], 'feedback')
            fid = ref['entity']['id']
            _, origin = stand.reconciler._signal(db,fid)
            docs.append(dict(previous_cursor=cursor,sequence=row['rowid'],manifest=m,manifest_digest=row['digest'],
                             feedback_id=fid,feedback_origin=origin))
            cursor=row['rowid']
        return dict(mode=mode,queue_policy_digest=cfg[1],raw_policy_digest=p['raw_policy_digest'],
                    provider_policy_digest=p['provider_policy_digest'],max_jobs=p['max_jobs'],
                    max_parallel=p['max_parallel_jobs'],expires=p['expires_at_epoch'],records=docs)
