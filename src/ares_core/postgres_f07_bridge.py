"""P2 reads only F07 runtime metadata; PostgreSQL owns all control writes.

No old state.db, raw values, model, proof or publication. Gaps caused by local
retirement are recorded explicitly, not represented as delivered samples.
One bounded feed invocation is idempotent on a shared PG cursor.
"""
from pathlib import Path
from .contracts import canonical_json,content_digest,digest_bytes,load_json,validate_id
from .runtime_live_origin import policy_for,RECEIPT,_pin
from .live_raw_contract import CATEGORY
from .postgres_control_binding import local_read,verify_binding,policy_documents
from .postgres_occurrence_queue import require,js,_KEYS,pos
from .postgres_occurrence_control import op

_FIELDS=('scope','source','operator_id','generation_id','classification','collector_config_sha256','runtime_stream_id')


def page(root,d,origin,after,limit,*,expired_before=None):
    """Read an immutable bounded projection in a WAL-aware SQLite transaction."""
    require(type(after) is int and after>=0 and 1<=limit<=128 and (expired_before is None or pos(expired_before)),'page')
    sb=canonical_json(d['scope'])
    with local_read(root,'runtime.db') as db:
        cfg=policy_for(db,sb,d['source'])
        require(cfg is not None and not cfg[3] and cfg[0]==origin and cfg[1]==d['origin_policy_digest'],'origin')
        ids=db.execute('SELECT id FROM research_stream').fetchall()
        require(len(ids)==1 and ids[0][0]==d['runtime_stream_id'],'stream')
        require(db.execute('SELECT 1 FROM research_failures WHERE scope<>? OR source<>? LIMIT 1',
                           (sb,d['source'])).fetchone() is None,'single_stream_source')
        high=db.execute("SELECT seq FROM sqlite_sequence WHERE name='research_failures'").fetchone()
        high=high[0] if high else 0
        require(high>=after,'journal_regressed')
        rows=db.execute("""SELECT j.seq,o.id,o.digest AS input_digest,o.received,o.expires,o.availability,
            o.active_attempt,o.outcome AS current_outcome,o.size,o.raw IS NOT NULL AS retained,
            o.upload,o.position,a.revision,a.outcome,a.pin,a.diagnostics,a.matches,
            p.body AS origin_body,p.digest AS origin_digest,e.birth_ms
            FROM research_failures j JOIN attempts a ON a.observation=j.observation AND a.revision=j.revision
            JOIN obs o ON o.id=j.observation LEFT JOIN live_origin_receipt p ON p.observation=o.id
            LEFT JOIN live_delivery_epoch e ON e.scope=o.scope AND e.source=o.source AND e.upload=o.upload AND e.position=o.position
            WHERE j.scope=? AND j.source=? AND j.seq>?"""+
            (" AND o.expires<=? AND o.active_attempt=1 AND o.outcome='unknown_format' AND a.revision=1" if expired_before is not None else "")+
            " ORDER BY j.seq LIMIT ?",(sb,d['source'],after,*(() if expired_before is None else (expired_before,)),limit)).fetchall()
        result=[]
        for r in rows:
            pin=load_json(r['pin'])
            require(pin['scope']==d['scope'] and pin['source_id']==d['source'],'pin')
            # Attestation belongs to attempt one. Later attempts preserve K06
            # identity but cannot turn into a live lexical material claim.
            require(r['origin_body'] is not None and r['birth_ms'] is not None,'origin_missing')
            att=load_json(r['origin_body'])
            expected={'format':RECEIPT,**{k:origin[k] for k in _FIELDS},
                      'policy_digest':cfg[1],'observation_id':r['id'],'upload_id':r['upload'],
                      'position':r['position'],'delivery_time_ms':r['birth_ms'],'input_digest':r['input_digest'],
                      'received_at_epoch':r['received'],'raw_expiry_epoch':r['expires']}
            require(type(att) is dict and set(att)==set(expected)|{'pin'} and
                    all(att[k]==v for k,v in expected.items()) and
                    content_digest(att)==r['origin_digest'] and canonical_json(att)==r['origin_body'],'origin_integrity')
            if r['revision']==1:require(att['pin']==_pin(pin),'origin_pin')
            f={'scope':d['scope'],'stream_id':d['runtime_stream_id'],'source':d['source'],
               'pin':_pin(pin),'outcome':r['outcome'],'input_digest':r['input_digest'],
               'diagnostics_digest':digest_bytes(r['diagnostics']),'matches_digest':digest_bytes(r['matches']),
               'identity_mode':'per_occurrence_v1','mode_digest':content_digest(policy_documents(d,origin)['mode']),
               'observation_id':validate_id(r['id']),'attempt':r['revision']}
            from .runtime_parser_overlay import _attempt
            preview=_attempt(db,r['id'])
            result.append({'preview':preview,'preview_unique':bool(preview and preview['state']=='unique_match'),'sequence':r['seq'],'feedback':f,'manifest_pin':pin,'input_bytes':r['size'],
                           'origin_digest':r['origin_digest'],'expires_at_epoch':r['expires'],
                           'retained':bool(r['retained'] and r['availability']=='retained'),
                           'current':r['active_attempt']==1 and r['current_outcome']=='unknown_format'})
        return result,high


def manifest_from_entry(d,origin,r,fid):
    f=r['feedback']
    p=policy_documents(d,origin)
    expires=min(r['expires_at_epoch'],origin['expires_at_epoch'],d['expires_at_epoch'])
    ref={'entity':{'scope':d['scope'],'kind':'runtime_feedback','id':fid},'revision':1,'content_digest':content_digest(f)}
    source={**{k:origin[k] for k in _FIELDS},'origin_policy_digest':d['origin_policy_digest'],
            'expires_at_epoch':origin['expires_at_epoch'],'max_raw_ttl_seconds':origin['max_raw_ttl_seconds']}
    return {'format':'ares.local.live-raw.manifest/1','scope':d['scope'],'source':d['source'],
            'operator_id':d['operator_id'],'runtime_stream_id':d['runtime_stream_id'],'classification':CATEGORY,
            'raw_source':source,'source_policy_digest':p['raw_policy_digest'],'provider_policy_digest':p['provider_policy_digest'],
            'observation_id':f['observation_id'],'attempt':1,'origin_digest':r['origin_digest'],
            'input_digest':f['input_digest'],'feedback_digest':content_digest(ref),'pin':r['manifest_pin'],
            'expires_at_epoch':expires,'input_bytes':r['input_bytes'],'raw_persisted_here':False}

def _feedback(db,q,fid,f):
    """Preserve exact K06 fact even if material expired or another domain owns it."""
    fp=content_digest(f)
    db.execute('INSERT INTO k06_feedback VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING',
               (q.key[0],fid,fp,js(f)))
    row=db.execute('SELECT fingerprint,origin FROM k06_feedback WHERE scope=%s AND id=%s',(q.key[0],fid)).fetchone()
    require(row is not None and tuple(row)==(fp,js(f)),'feedback_conflict')
    db.execute('INSERT INTO k06_occurrences VALUES (%s,%s,%s,%s,%s,NULL) ON CONFLICT DO NOTHING',
               (*q.key[:2],f['observation_id'],f['attempt'],fid))
    row=db.execute('SELECT feedback FROM k06_occurrences WHERE scope=%s AND stream=%s AND observation=%s AND revision=%s',
                   (*q.key[:2],f['observation_id'],f['attempt'])).fetchone()
    require(row is not None and row[0]==fid,'feedback_conflict')


def _advance(db,q,previous,sequence,*,observation,attempt,source_digest,outcome):
    require(pos(sequence) and sequence>previous,'cursor')
    db.execute('INSERT INTO p2_ingress_disposition VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)',
               (*q.key,sequence,observation,attempt,source_digest,outcome))
    changed=db.execute('UPDATE p2_ingress_cursor SET sequence=%s WHERE '+_KEYS+' AND sequence=%s',
                       (sequence,*q.key,previous)).rowcount
    require(changed==1,'cursor_conflict')
    db.execute('INSERT INTO k06_cursors VALUES (%s,%s,%s,%s) ON CONFLICT(scope,stream,source) DO UPDATE SET seq=excluded.seq',
               (*q.key[:3],sequence))


def scan_once(root,store,*,limit=32):
    d,origin,q=verify_binding(root,store)
    q._authorized('scan')
    require(type(limit) is int and 1<=limit<=128,'page')
    # Never hold PG locks while reading the local SQLite journal.
    with q.session._native_occurrence_atomic() as db:
        prior=db.execute('SELECT sequence FROM p2_ingress_cursor WHERE '+_KEYS,q.key).fetchone()
        require(prior is not None,'cursor')
        cursor=prior[0]
    rows,high=page(root,d,origin,cursor,limit)
    with q.session._native_occurrence_atomic() as db:
        # Recheck exact authority after the read, no second owner can move cursor.
        cfg,row=q._cfg(db)
        q._active(cfg,row)
        prior=db.execute('SELECT sequence FROM p2_ingress_cursor WHERE '+_KEYS+' FOR UPDATE',q.key).fetchone()
        require(prior is not None,'cursor')
        if prior[0]!=cursor:return {'state':'retry_cursor','cursor':prior[0],'processed':0}
        processed=0;gaps=0
        for r in rows:
            seq,f=r['sequence'],r['feedback']
            if seq>cursor+1:
                last=seq-1
                _advance(db,q,cursor,last,observation=None,attempt=None,
                         source_digest=content_digest({'after':cursor,'through':last,'scope':d['scope'],'stream':d['runtime_stream_id']}),
                         outcome='source_journal_gap')
                gaps+=last-cursor;cursor=last
            fid=op([d['binding_id'],f['stream_id'],f['observation_id'],f['attempt'],'k06-feedback'])
            available=f['attempt']==1 and f['outcome']=='unknown_format' and r['retained'] and r['current'] and not r['preview_unique']
            expires=min(r['expires_at_epoch'],origin['expires_at_epoch'],d['expires_at_epoch'])
            if available and q._now()<expires:
                manifest=manifest_from_entry(d,origin,r,fid)
                _,queue_row=q._cfg(db)
                job=q.import_committed(previous_cursor=queue_row['cursor'],sequence=seq,manifest=manifest,
                                       manifest_digest=content_digest(manifest),feedback_id=fid,feedback_origin=f,authorize=True)
                if job is None:return {'state':'capacity','cursor':cursor,'processed':processed,'gaps':gaps}
                outcome='queued' if job['state']=='queued' else 'expired'
            else:
                _feedback(db,q,fid,f)
                if r['preview_unique']:
                    from .postgres_independent_evidence import observe_preview
                    observe_preview(db,q,r,effective_expiry=expires)
                outcome='parser_preview_known' if r['preview_unique'] else ('other_or_historical_failure' if f['attempt']!=1 or f['outcome']!='unknown_format' else 'material_unavailable')
            _advance(db,q,cursor,seq,observation=f['observation_id'],attempt=f['attempt'],
                     source_digest=content_digest(r),outcome=outcome)
            cursor=seq;processed+=1
        # A non-full page has exhausted its read snapshot; any later sequence in
        # its highwater was retired before the page, not an intact pending row.
        if len(rows)<limit and high>cursor:
            _advance(db,q,cursor,high,observation=None,attempt=None,
                     source_digest=content_digest({'after':cursor,'through':high,'scope':d['scope'],'stream':d['runtime_stream_id']}),
                     outcome='source_journal_gap')
            gaps+=high-cursor;cursor=high
        return {'state':'ok','cursor':cursor,'processed':processed,'gaps':gaps}
