"""Actual host launcher against deterministic scripted Docker; not Docker proof."""
import hashlib,json,os,stat,sys,time,unittest
from pathlib import Path
from uuid import uuid4
import test_stand_pilot as fixture

class LiveLauncherTests(unittest.TestCase):
    def setUp(self):
        f=fixture.LauncherTests('test_explicit_v2_config_activation_and_overlay')
        f.setUp();self.addCleanup(f.doCleanups);self.f=f
        base=f.root.parent
        self.origin=base/'origin-status.json';self.family=base/'family-status.json';self.ever=base/'ever';self.ingress=base/'ingress'
        old=f.fake.read_text()
        # Expand only the synthetic Docker fixture. Other legacy branches unchanged.
        old=old.replace("if activated:st['runtime']['delivery_horizon']={'configured':True}",
            "if activated:st['runtime'].update(delivery_horizon={'configured':True},retirement={'accepted_lifetime':0})")
        at=old.index("if a[:2]==['context','show']")
        extension=f'''
import hashlib
origin=Path({str(self.origin)!r});family=Path({str(self.family)!r});ever=Path({str(self.ever)!r});ingress=Path({str(self.ingress)!r})
identity={{'scope':{{'installation_id':'test','tenant_id':'test','environment_id':'test'}},'operator_id':'test','source':'synthetic.audit','runtime_stream_id':'test-stream'}}
live='ARES_PILOT_LIVE_ORIGIN_DIGEST' in os.environ
if a[:1]==['compose'] and 'up' in a and a[-1]=='vector':ever.touch()
if a[:1]==['compose'] and 'up' in a and a[-1]=='ingress':ingress.touch()
if a[:1]==['compose'] and 'run' in a:
 helper=next((x for x in a if 'sys.stdin.buffer.read' in x),None)
 module=next((m for m in ['ares_core.stand_live_origin','ares_core.stand_live_family'] if m in a or (helper and m in helper)),None)
 if module:
  path=origin if module.endswith('origin') else family
  val=json.loads(path.read_text()) if path.exists() else {{**identity,'configured':False,'active':False,'enabled':False,'external_model_authorized':False}}
  if helper:
   raw=sys.stdin.buffer.read();assert hashlib.sha256(raw).hexdigest()==a[-1]
   doc=json.loads(raw);assert raw.decode() not in ' '.join(a);assert 'policy-data-marker' not in ' '.join(a)
   pd=hashlib.sha256(json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
   val={{**identity,'configured':True,'active':True,'enabled':True,'external_model_authorized':False,'policy_digest':pd}}
   if module.endswith('origin'):val.update(generation_id=doc['generation_id'],collector_config_sha256=doc['collector_config_sha256'])
   path.write_text(json.dumps(val))
  elif 'revoke' in a:val.update(revoked=True,active=False,enabled=False);path.write_text(json.dumps(val))
  elif 'tick' in a:val.update(family_count=2,stored_refs=0)
  print(json.dumps(val));sys.exit(0)
if a[:1]==['compose'] and 'ps' in a and '-q' in a and live:
 if a[-1]=='ingress' and ingress.exists():print('f'*64)
 elif a[-1]=='vector' and ever.exists():print({fixture.CID!r})
 sys.exit(0)
if a[:1]==['compose'] and 'ps' in a and '-a' in a and '-q' in a and not live and ever.exists():print({fixture.CID!r});sys.exit(0)
if a[:1]==['inspect'] and live:
 cid=a[1] if a[1]!='--format' else a[-1];fmt=a[-1] if a[1]!='--format' else a[2]
 service='vector' if cid=={fixture.CID!r} else 'ingress'
 if 'State.Status' in fmt:val={{'status':'running','exit':0,'restarts':0}}
 elif fmt=='{{{{json .Config.Labels}}}}':val={{'com.docker.compose.project':p,'com.docker.compose.service':service}}
 elif fmt=='{{{{json .Mounts}}}}':val=[{{'Type':'bind','Source':os.environ['ARES_PILOT_VECTOR_CONFIG'],'Destination':'/etc/vector/pilot.toml','RW':False}}] if service=='vector' else [{{'Type':'volume','Name':p+'_runtime-state','Destination':'/var/lib/ares','RW':True}}]
 elif fmt=='{{{{json .HostConfig.Tmpfs}}}}':val={{'/var/lib/vector':'rw'}}
 elif fmt=='{{{{json .Image}}}}':val=imageid
 elif fmt=='{{{{json .Config.Cmd}}}}':
  val=['--config','/etc/vector/pilot.toml','--require-healthy','true'] if service=='vector' else ['--bind','0.0.0.0','--allow-nonloopback','--port','5515','--source',os.environ['ARES_PILOT_SOURCE'],'--approve-local-processing','--batch-rows',os.environ['ARES_PILOT_BATCH_ROWS'],'--idle-timeout-seconds',os.environ['ARES_PILOT_IDLE_SECONDS'],'--delivery-v2','--live-origin-policy-digest',os.environ['ARES_PILOT_LIVE_ORIGIN_DIGEST'],'--collector-config-sha256',os.environ['ARES_PILOT_LIVE_CONFIG_SHA256']]
 elif fmt=='{{{{json .HostConfig.LogConfig.Type}}}}':val='none'
 elif fmt=='{{{{json .HostConfig.PortBindings}}}}':val={{k:[{{'HostIp':'127.0.0.1','HostPort':os.environ['ARES_PILOT_PORT']}}] for k in ('5514/tcp','5514/udp')}} if service=='vector' else {{}}
 else:raise AssertionError(a)
 print(json.dumps(val));sys.exit(0)
'''
        f.fake.write_text(old[:at]+extension+old[at:]);f.fake.chmod(0o700)
        f.cli('configure',*f.opts,'--delivery-v2');f.cli('install','--delivery-v2')
        f.cli('activate-horizon','--delivery-v2','--delivery-horizon-seconds','20','--clock-skew-seconds','2',
              '--min-completed-age-seconds','3','--max-tombstones','40','--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
        info=json.loads(f.cli('live-origin-info','--delivery-v2').stdout)
        self.doc={'format':'ares.runtime.live-origin.policy/1.0.0',**{k:info[k] for k in ('scope','source','operator_id','runtime_stream_id')},
                  'collector_config_sha256':info['collector_config_sha256'],'generation_id':str(uuid4()),
                  'classification':'synthetic_live_test','expires_at_epoch':int(time.time())+600,'max_raw_ttl_seconds':60,'local_capture_authorized':True}
        self.path=base/'private-origin.json'
        self.sha=self.write(self.path,self.doc)
    def write(self,path,doc):
        raw=json.dumps(doc,sort_keys=True,separators=(',',':')).encode();path.write_bytes(raw);path.chmod(0o600);return hashlib.sha256(raw).hexdigest()
    def approve(self,*,success=True,extra=()):
        return self.f.cli('approve-live-origin','--delivery-v2','--policy',str(self.path),'--policy-sha256',self.sha,
                          '--approve-local-live-origin',*extra,success=success)
    def test_exact_private_policy_receipt_and_start_revoke_family(self):
        f=self.f
        before=len(f.calls());self.approve();self.approve()
        receipt=json.loads((f.root/'pilot-live-origin.json').read_text())
        self.assertEqual(receipt['collector_config_sha256'],self.doc['collector_config_sha256'])
        self.assertEqual(receipt['generation_id'],self.doc['generation_id'])
        self.assertEqual(stat.S_IMODE((f.root/'pilot-live-origin.json').stat().st_mode),0o600)
        self.assertNotIn('policy-data-marker',str(f.calls()[before:]))
        self.assertNotIn(str(self.path),str(f.calls()[before:]))
        f.cli('start','--delivery-v2','--disk-buffer',success=False)
        f.cli('start',success=False)
        family_path=f.root.parent/'family.json'
        doc={'format':'ares.local.stand.live-family.policy/1.0.0',**{k:self.doc[k] for k in ('scope','source','operator_id','runtime_stream_id')},
             'origin_policy_digest':'f'*64,'expires_at_epoch':self.doc['expires_at_epoch'],'local_classification_authorized':True,
             'classifier':{'kind':'literal-marker-token-v1','token_kind':'ascii_token','max_token_bytes':16,
                           'marker':'policy-data-marker','terminator':' ','max_scan_bytes':128},
             'max_decisions':4,'max_families':2,'protected_refs_authorized':False,'max_refs_per_family':0,'max_total_refs':0,'sample_max_age_seconds':0}
        sha=self.write(family_path,doc)
        f.cli('approve-live-family','--delivery-v2','--policy',str(family_path),'--policy-sha256',sha,'--approve-local-family-observation',success=False)
        doc['origin_policy_digest']=receipt['policy_digest'];sha=self.write(family_path,doc)
        f.cli('approve-live-family','--delivery-v2','--policy',str(family_path),'--policy-sha256',sha,'--approve-local-family-observation')
        f.cli('live-family-tick','--delivery-v2','--limit','129',success=False)
        f.cli('live-family-tick','--delivery-v2','--limit','4')
        f.cli('revoke-live-family','--delivery-v2','--approve')
        f.cli('start','--delivery-v2')
        conn,_=f.listener.accept()
        with conn:self.assertEqual(conn.recv(1),b'')
        overlay=str(fixture.pilot.REPO/'compose.stand-pilot-live-origin.yaml')
        calls=f.calls()
        self.assertTrue(any(overlay in a and '--no-recreate' in a and a[-2:]==['dashboard','ingress'] for a in calls))
        self.assertTrue(any(overlay in a and '--no-recreate' in a and a[-2:]==['worker','vector'] for a in calls))
        self.approve(success=False)
        old=(f.root/'pilot-live-origin.json').read_bytes()
        f.cli('revoke-live-origin','--delivery-v2','--approve')
        f.cli('start','--delivery-v2',success=False)
        self.assertEqual((f.root/'pilot-live-origin.json').read_bytes(),old)
        f.cli('stop','--delivery-v2')
        self.assertFalse(any('down' in a or 'rm' in a for a in f.calls()))

    def test_bad_sha_source_collector_config_and_old_receiver_refuse(self):
        f=self.f;old=self.doc.copy()
        for changed in ({**old,'source':'other'},{**old,'collector_config_sha256':'b'*64}):
            self.sha=self.write(self.path,changed);self.approve(success=False)
        self.sha=self.write(self.path,old)
        self.approve(success=False,extra=('--disk-buffer',))
        self.approve(success=False,extra=('--control-profile',))
        self.ever.touch();self.approve(success=False)
        self.assertFalse((f.root/'pilot-live-origin.json').exists())
        self.assertFalse(self.origin.exists())
