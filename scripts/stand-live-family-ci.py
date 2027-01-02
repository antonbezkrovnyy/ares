#!/usr/bin/env python3
"""Actual Docker Vector V2 live-origin/family acceptance, fresh synthetic CI only."""
import hashlib,importlib.util,json,os,socket,subprocess,sys,tempfile,time
from pathlib import Path
from uuid import uuid4

REPO=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('pilot_ci',REPO/'scripts/stand-pilot-ci.py')
ci=importlib.util.module_from_spec(spec);spec.loader.exec_module(ci)
MARKER='PRIVATE_SYNTHETIC_LIVE_FAMILY'

def private_policy(path,doc):
    raw=json.dumps(doc,sort_keys=True,separators=(',',':')).encode('ascii')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw)
    return hashlib.sha256(raw).hexdigest()

def wait_snapshot(token,count,*,classified=None):
    until=time.monotonic()+120
    while time.monotonic()<until:
        status,body=ci.dashboard(token)
        if MARKER.encode() in body or b'live-alpha-private' in body or b'live-beta-private' in body:
            raise RuntimeError('live_family.dashboard_raw_exposure')
        if status==200:
            s=json.loads(body)['snapshot'];r=s['runtime'];d=s['dashboard_details'].get('live_family',{})
            got=r.get('retirement',{}).get('accepted_lifetime')
            if got is not None and got>count:raise RuntimeError('live_family.unexpected_traffic')
            if got==count and d.get('available') and d.get('hot_attested_observations')==count:
                outcomes=r['latest_outcomes'];unknown=outcomes['unknown_format'];pending=outcomes['received']
                # Durable intake precedes terminal parser evaluation. A WAL
                # snapshot can correctly observe the intermediate received row.
                if unknown+pending!=count:raise RuntimeError('live_family.unexpected_outcome')
                if unknown!=count:
                    time.sleep(.5);continue
                if classified is None or d.get('counts',{}).get('classified')==classified:
                    if d['source_classification']!='synthetic_live_test' or d.get('external_model_authorized') is not False:
                        raise RuntimeError('live_family.origin_classification')
                    accounting=s['model_accounting']
                    if (accounting.get('available') is True and accounting.get('calls')!=0) or (accounting.get('available') is not True and accounting.get('reason')!='not_provisioned'):
                        raise RuntimeError('live_family.model_accounting_unexpected')
                    return d
        time.sleep(.5)
    raise RuntimeError('live_family.counts_not_observed')

def main():
    with socket.socket() as test:test.bind(('127.0.0.1',8765))
    with socket.socket() as tcp:
        tcp.bind(('127.0.0.1',0));port=tcp.getsockname()[1]
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:udp.bind(('127.0.0.1',port))
    with tempfile.TemporaryDirectory(prefix='ares-live-family-ci-') as td:
        d=Path(td)/'stand'
        def stand(action,*args,**kw):return ci.execute('sh','scripts/stand.sh',action,str(d),*args,**kw)
        def argv(action,*args):return [sys.executable,'scripts/stand-pilot.py',action,str(d),'--delivery-v2',*args]
        def pilot(action,*args,capture=False,check=True):return ci.execute(*argv(action,*args),capture=capture,check=check)
        def retry(action,*args):
            # Retry owner-lock busy/read-only transient on this *isolated* test stand.
            # Approval commands are not retried automatically here.
            end=time.monotonic()+30
            while time.monotonic()<end:
                p=subprocess.run(argv(action,*args),cwd=REPO,capture_output=True,timeout=60)
                if p.returncode==0:return json.loads(p.stdout)
                if b'pilot.live_admin_busy' not in p.stderr:raise RuntimeError('live_family.admin_failed')
                time.sleep(.5)
            raise RuntimeError('live_family.admin_unavailable')
        def send(name,message,*,udp=False):
            body=json.dumps({'family':name,'message':MARKER+'-'+message},separators=(',',':')).encode()
            if udp:
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.sendto(body,('127.0.0.1',port))
            else:
                with socket.create_connection(('127.0.0.1',port),timeout=10) as s:s.sendall(body+b'\n')
        installed=False;broker=False
        try:
            stand('init')
            pilot('configure','--source','synthetic.audit','--listen','127.0.0.1','--port',str(port),
                  '--batch-rows','8','--frame-bytes','4096','--vector-events','64','--idle-seconds','10',
                  '--http-timeout-seconds','300','--retry-attempts','20','--approve-local-processing')
            pilot('install');installed=True
            stand('start');broker=True
            stand('operator','init','--demo-policy','--source','synthetic.audit','--ttl-seconds','120','--max-observations','32')
            stand('sample-prepare');r='/var/lib/ares/synthetic-sample'
            bundle=json.loads(stand('operator','admit-native','--rules',r+'/rules-kv.json','--examples',r+'/controls-kv.json',capture=True))['bundle_id']
            stand('operator','activate-native','--bundle-id',bundle,'--expected-bundle-id','none','--operation-id',str(uuid4()))
            pilot('activate-horizon','--delivery-horizon-seconds','60','--clock-skew-seconds','2',
                  '--min-completed-age-seconds','1','--max-tombstones','32',
                  '--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
            info=json.loads(pilot('live-origin-info',capture=True))
            assert info['configured'] is False
            ident={k:info[k] for k in ('scope','source','operator_id','runtime_stream_id')}
            expires=int(time.time())+1800
            origin={'format':'ares.runtime.live-origin.policy/1.0.0',**ident,'generation_id':str(uuid4()),
                    'classification':'synthetic_live_test','collector_config_sha256':info['collector_config_sha256'],
                    'expires_at_epoch':expires,'max_raw_ttl_seconds':120,'local_capture_authorized':True}
            op=Path(td)/'origin.json';sha=private_policy(op,origin)
            approved=json.loads(pilot('approve-live-origin','--policy',str(op),'--policy-sha256',sha,'--approve-local-live-origin',capture=True))
            assert approved['active'] and approved['classification']=='synthetic_live_test'
            family={'format':'ares.local.stand.live-family.policy/1.0.0',**ident,'origin_policy_digest':approved['policy_digest'],
                    'expires_at_epoch':expires,'local_classification_authorized':True,
                    'classifier':{'kind':'strict-json-v1','token_kind':'ascii_token','max_token_bytes':32,
                                  'discriminator_key':'family','required_fields':{'message':'string'},'optional_fields':{}},
                    'max_decisions':32,'max_families':4,'protected_refs_authorized':False,
                    'max_refs_per_family':0,'max_total_refs':0,'sample_max_age_seconds':0}
            fp=Path(td)/'family.json';sha=private_policy(fp,family)
            pilot('approve-live-family','--policy',str(fp),'--policy-sha256',sha,'--approve-local-family-observation')
            pilot('start')
            token=pilot('url',capture=True).decode().strip().split('#',1)[1]
            assert ci.dashboard()[0]==403
            send('live-alpha-private','one');send('live-alpha-private','two');send('live-beta-private','three',udp=True)
            wait_snapshot(token,3)
            tick=retry('live-family-tick','--limit','8')
            assert tick['family_count']==2 and tick['counts']['classified']==3 and tick['stored_refs']==0
            before=wait_snapshot(token,3,classified=3)
            assert before['family_count']==2 and before['stored_refs']==0
            pilot('stop');pilot('start')
            new=pilot('url',capture=True).decode().strip().split('#',1)[1]
            assert new!=token and ci.dashboard(token)[0]==403
            after=wait_snapshot(new,3,classified=3)
            assert after['family_count']==2 and after['stored_refs']==0
            assert retry('revoke-live-family','--approve')['enabled'] is False
            send('live-alpha-private','four');wait_snapshot(new,4)
            assert retry('live-family-tick','--limit','8')['counts']['classified']==3
            after=wait_snapshot(new,4,classified=3)
            assert after['family_authority_recorded_active'] is False and after['source_authority_recorded_active'] is True
            assert retry('revoke-live-origin','--approve')['revoked'] is True
            pilot('stop')
            bad=subprocess.run(argv('start'),cwd=REPO,capture_output=True,timeout=60)
            assert bad.returncode!=0 and b'pilot.live_origin_policy_inactive' in bad.stderr
            print('Actual isolated Vector V2 live origin, local HMAC family counts, private dashboard and restart/revocation verified.')
        finally:
            # Fresh synthetic project only. Retain all volumes, no global cleanup.
            if installed:pilot('stop',check=False)
            if broker:stand('stop',check=False)
if __name__=='__main__':main()
