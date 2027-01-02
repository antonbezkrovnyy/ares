"""One-incident owner recovery; no traffic evaluation, new pin or cold fallback."""
import hashlib,os
from pathlib import Path
from .contracts import canonical_json,content_digest,load_json,validate_id
from .runtime_stand import RuntimeStand,_owned_file,_binary_digest,_verify_event_artifact
from .runtime_flow import _validate_result
from .runtime_stream import StreamPool
from .stand_ingress import exclusive_ingress
from . import runtime_stream_guard as guard
from .bundle_registry import BundleRegistry

FORMAT='ares.runtime.stream-recovery-approval/1'
RECEIPT='ares.runtime.stream-recovery-receipt/1'
FIELDS=set('format scope source operator_id operation_id quarantine_digest mode_digest stream_id runtime_sha256 quarantine_pin active_pin investigation_sha256 decision'.split())
RECOVERY_SCHEMA=(
    """CREATE TABLE IF NOT EXISTS runtime_stream_recovery(
    scope BLOB NOT NULL,source TEXT NOT NULL,quarantine_digest TEXT NOT NULL,
    operation_id TEXT NOT NULL,body BLOB NOT NULL,digest TEXT NOT NULL,
    PRIMARY KEY(scope,source,quarantine_digest),UNIQUE(scope,source,operation_id))""",
    """CREATE TRIGGER IF NOT EXISTS runtime_stream_recovery_no_update
    BEFORE UPDATE ON runtime_stream_recovery BEGIN SELECT RAISE(ABORT,'immutable recovery'); END""",
    """CREATE TRIGGER IF NOT EXISTS runtime_stream_recovery_no_delete
    BEFORE DELETE ON runtime_stream_recovery BEGIN SELECT RAISE(ABORT,'immutable recovery'); END""",
)

def _controls(stand,pin):
    g=guard.need;artifact=stand.bundles.artifact(pin);ev=stand.bundles.evidence(pin)
    g(content_digest(ev['examples'])==ev['manifest']['examples_digest'],'runtime.stream_recovery_controls')
    # Fresh independent actual Rust gate, never pending input.
    g(_binary_digest(stand.runtime.binary)==stand.runtime_sha256,'runtime.stream_recovery_binary')
    report=stand.runtime.gate(artifact,ev['examples']);BundleRegistry._gate_report(artifact,ev['examples'],report)
    g(canonical_json(report)==canonical_json(ev['gate']),'runtime.stream_recovery_controls')
    with StreamPool(stand.runtime.binary,stand.runtime_sha256,guard.stream_policy(stand.stream_mode['policy'])) as probe:
        g(probe.evaluate(pin,artifact,[])==[],'runtime.stream_recovery_controls')
        for ex in ev['examples']:
            record={k:ex[k] for k in ('scope','source','observation_id','raw')}
            # Cold control oracle only, not a fallback for any observation.
            cold=stand.runtime.evaluate(artifact,[record]);warm=probe.evaluate(pin,artifact,[record])
            g(len(cold)==len(warm)==1 and canonical_json(cold)==canonical_json(warm),'runtime.stream_recovery_controls')
            _verify_event_artifact(warm[0],artifact)
            _validate_result(warm[0],pin,stand.scope,stand.source,record['observation_id'],stand.policy.max_event_bytes)
    g(_binary_digest(stand.runtime.binary)==stand.runtime_sha256,'runtime.stream_recovery_binary')
    return {'pin':pin,'examples_digest':ev['manifest']['examples_digest'],'gate_digest':content_digest(report),'control_count':len(ev['examples'])}

def _pending(flow,q):
    row=flow._row(q['scope'],q['observation_id'])
    a=flow.db.execute('SELECT * FROM attempts WHERE observation=? AND revision=?',(q['observation_id'],q['attempt'])).fetchone()
    guard.need(row['source']==q['source'] and row['active_attempt']==q['attempt'] and a is not None and load_json(a['pin'])==q['pin'] and a['outcome']==row['outcome'] and row['outcome'] in ('received','lost') and a['event'] is None,'runtime.stream_recovery_pending')
    if row['outcome']=='received':
        guard.need(row['availability']=='retained' and a['completed'] is None and row['raw'] is not None and hashlib.sha256(row['raw']).hexdigest()==row['digest'],'runtime.stream_recovery_pending')
        try:row['raw'].decode('utf-8')
        except UnicodeDecodeError:raise guard.StreamGuardError('runtime.stream_recovery_pending') from None
    else:guard.need(row['raw'] is None and a['completed'] is not None,'runtime.stream_recovery_pending')
    pending=row['outcome']=='received' and flow._now()<row['expires']
    return {'attempt':q['attempt'],'pin':q['pin'],'pending':pending,'resume':('initial_worker' if q['attempt']==1 and a['operation']=='intake' else 'owner_replay_only') if pending else 'none_input_lost'}

def _projection(body,digest,*,historical=False):
    return {'mode':'prepared_stream','quarantined':False,
            'historical_receipt':historical,'recovery_receipt_digest':digest,
            'quarantine_digest':body['quarantine_digest'],
            'control_count':sum(x['control_count'] for x in body['proofs']),
            'verified_pin_count':len(body['proofs']),
            'pending_at_clear':body['pending']['pending'],'resume':body['pending']['resume'],
            'model_calls_added_by_command':0,'cleared_at_epoch':body['cleared_at_epoch']}

def _historical(db,key,p,approval_sha):
    if not guard.table(db,'runtime_stream_recovery'):return None
    rows=db.execute('SELECT quarantine_digest,operation_id,body,digest FROM runtime_stream_recovery WHERE scope=? AND source=? AND (quarantine_digest=? OR operation_id=?)',(*key,p['quarantine_digest'],p['operation_id'])).fetchall()
    if not rows:return None
    g=guard.need;g(len(rows)==1,'runtime.stream_recovery_conflict')
    r=rows[0];body=load_json(r['body'])
    g(type(body) is dict and set(body)=={'format','scope','source','quarantine','quarantine_digest','approval','approval_sha256','approval_digest','proofs','pending','cleared_at_epoch'}
      and body['format']==RECEIPT and content_digest(body)==r['digest']
      and canonical_json(body['scope'])==key[0] and body['source']==key[1]
      and body['quarantine_digest']==r['quarantine_digest']==p['quarantine_digest']
      and content_digest(body['quarantine'])==p['quarantine_digest']
      and body['approval']==p and p['operation_id']==r['operation_id']
      and body['approval_sha256']==approval_sha and body['approval_digest']==content_digest(p),
      'runtime.stream_recovery_conflict')
    return _projection(body,r['digest'],historical=True)

def _binding(s,q,mode):
    return {'format':FORMAT,'scope':s.scope,'source':s.source,'operator_id':s.operator_id,
            'runtime_sha256':s.runtime_sha256,'stream_id':s.flow.research_stream_id,
            'quarantine_digest':q[1],'mode_digest':mode[1],
            'quarantine_pin':q[0]['pin'],'active_pin':s.active_pin()}

def inspect(root,runtime,quarantine_digest):
    with RuntimeStand.open(root,runtime_binary=runtime) as s:
        f=s.flow;key=(canonical_json(s.scope),s.source)
        with f._tx():
            guard.need(s.stream_mode is not None,'runtime.stream_recovery_missing')
            mode=guard.verify_mode(f.db,s.stream_mode,*key);q=guard.quarantine(f.db,*key)
            guard.need(q is not None and q[1]==quarantine_digest,'runtime.stream_recovery_binding')
            _pending(f,q[0]);bound=_binding(s,q,mode)
            guard.need(bound['active_pin'] is not None,'runtime.stream_recovery_binding')
            return bound

def recover(root,runtime,approval_path,approval_sha,*,approve):
    g=guard.need;g(approve is True,'runtime.stream_recovery_approval')
    fd=_owned_file(approval_path,writable=False)
    with os.fdopen(fd,'rb') as f:raw=f.read(32*1024+1)
    g(len(raw)<=32*1024 and guard.digest(approval_sha) and hashlib.sha256(raw).hexdigest()==approval_sha,'runtime.stream_recovery_approval')
    p=load_json(raw)
    g(type(p) is dict and set(p)==FIELDS and p['format']==FORMAT and p['decision']=='resume_after_local_investigation' and all(guard.digest(p[k]) for k in ('quarantine_digest','mode_digest','runtime_sha256','investigation_sha256')),'runtime.stream_recovery_approval')
    validate_id(p['operation_id']);validate_id(p['stream_id'])
    with exclusive_ingress(root),RuntimeStand.open(root,runtime_binary=runtime) as s:
        f=s.flow;key=(canonical_json(s.scope),s.source);s.session.authorize('runtime.stream.recover')
        g(s.stream_mode is not None and (p['scope'],p['source'],p['operator_id'],p['runtime_sha256'],p['stream_id'])==(s.scope,s.source,s.operator_id,s.runtime_sha256,f.research_stream_id),'runtime.stream_recovery_binding')
        def current():
            mode=guard.verify_mode(f.db,s.stream_mode,*key)
            g(mode[1]==p['mode_digest'],'runtime.stream_recovery_binding')
            q=guard.quarantine(f.db,*key)
            if q is not None:
                bound=_binding(s,q,mode)
                g(all(p[k]==v for k,v in bound.items()) and p['active_pin'] is not None,'runtime.stream_recovery_binding')
            return q
        with f._tx():
            q=current()
            if q is None:
                prior=_historical(f.db,key,p,approval_sha);g(prior is not None,'runtime.stream_recovery_missing');return prior
            _pending(f,q[0]);g(not _historical(f.db,key,p,approval_sha),'runtime.stream_recovery_conflict')
        proofs=[_controls(s,p['quarantine_pin'])]
        if p['active_pin']!=p['quarantine_pin']:proofs.append(_controls(s,p['active_pin']))
        with f._tx():
            final=current();g(final==q and _binary_digest(s.runtime.binary)==s.runtime_sha256,'runtime.stream_recovery_conflict')
            # Normal retention still applies during operator investigation.
            f._expire(f._now())
            pending=_pending(f,q[0]);g(not _historical(f.db,key,p,approval_sha),'runtime.stream_recovery_conflict')
            for stmt in RECOVERY_SCHEMA:f.db.execute(stmt)
            body={'format':RECEIPT,'scope':s.scope,'source':s.source,'quarantine':q[0],'quarantine_digest':q[1],'approval':p,'approval_sha256':approval_sha,'approval_digest':content_digest(p),'proofs':proofs,'pending':pending,'cleared_at_epoch':f._now()}
            digest=content_digest(body)
            f.db.execute('INSERT INTO runtime_stream_recovery VALUES(?,?,?,?,?,?)',(*key,q[1],p['operation_id'],canonical_json(body),digest))
            n=f.db.execute('DELETE FROM runtime_stream_quarantine WHERE scope=? AND source=? AND digest=?',(*key,q[1])).rowcount
            g(n==1,'runtime.stream_recovery_conflict')
        return _projection(body,digest)
