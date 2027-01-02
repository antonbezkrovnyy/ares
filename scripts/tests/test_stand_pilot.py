"""Actual host launcher entrypoint against scripted Docker, no daemon claim."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'stand-pilot.py'
spec = importlib.util.spec_from_file_location('stand_pilot', SCRIPT)
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)
PROJECT = 'ares-stand-' + 'a'*16
PASSWORD = 'b'*48
IMAGE = 'timberio/vector@sha256:' + 'c'*64
IMAGE_ID = 'sha256:' + 'd'*64
CID = 'e'*64


class LauncherTests(unittest.TestCase):
    def test_live_occurrence_approval_has_closed_container_arguments(self):
        for enabled in (False,True):
            cmd=pilot.live_policy_stdin('ares_core.stand_live_origin','--approve-local-live-origin','a'*64,per_occurrence=enabled)
            self.assertEqual(cmd[-1],'a'*64)
            compile(cmd[-2],'<container policy helper>','exec')
            self.assertEqual('--approve-per-occurrence-research' in cmd[-2],enabled)
        args=pilot.parse(['approve-live-origin','/tmp/stand','--delivery-v2','--disk-buffer','--control-profile','--policy','/tmp/policy.json','--policy-sha256','a'*64,'--approve-local-live-origin','--approve-per-occurrence-research'])
        self.assertTrue(args.delivery_v2 and args.disk_buffer and args.control_profile and args.approve_per_occurrence_research)

    def test_subprocess_stdin_closed_unless_exact_payload(self):
        with patch.object(pilot.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'')) as call:
            pilot.run(['docker','info'],collect=True);self.assertEqual(call.call_args.kwargs['stdin'],subprocess.DEVNULL);self.assertNotIn('input',call.call_args.kwargs)
            pilot.run(['docker','compose','run'],collect=True,input_bytes=b'fixture-private-test-key');self.assertEqual(call.call_args.kwargs['input'],b'fixture-private-test-key');self.assertNotIn('stdin',call.call_args.kwargs)

    def test_explicit_public_vector_configuration(self):
        c={'source':'synthetic.audit','listen':'192.0.2.1','port':5514,'trusted_private_link':False,
           'batch_rows':1,'frame_bytes':4096,'vector_events':8,'idle_seconds':1,
           'http_timeout_seconds':60,'retry_attempts':20,'local_processing_authorized':True}
        with self.assertRaises(pilot.PilotError):pilot.validated(c)
        c['public_vector_ingress']=True
        self.assertEqual(pilot.validated(c),c)
        for value in ('0.0.0.0','127.0.0.1','224.1.1.1','169.254.1.1'):
            with self.assertRaises(pilot.PilotError):pilot.validated({**c,'listen':value})
        with self.assertRaises(pilot.PilotError):pilot.validated({**c,'trusted_private_link':True})

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)/'stand'
        self.root.mkdir(mode=0o700)
        env = self.root/'stand.env'
        env.write_text(f'ARES_STAND_PROJECT={PROJECT}\nARES_STAND_NATS_PASSWORD={PASSWORD}\n')
        env.chmod(0o600)
        self.bin = Path(t.name)/'bin'; self.bin.mkdir()
        self.log = Path(t.name)/'calls'
        self.fake = self.bin/'docker'
        self.disk_volume = Path(t.name)/'disk-volume'
        self.disk_initialized = Path(t.name)/'disk-initialized'
        self.disk_bad = Path(t.name)/'disk-bad'
        self.owner = Path(t.name)/'running-owner'
        self.horizon = Path(t.name)/'horizon-active'
        self.vector_running = Path(t.name)/'vector-running'
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(('127.0.0.1',0))
        self.listener.listen(4)
        self.port = self.listener.getsockname()[1]
        self.fake.write_text('#!'+sys.executable+'\n'+f'''
import json,os,sys
from pathlib import Path
a=sys.argv[1:]
dv=Path({str(self.disk_volume)!r});di=Path({str(self.disk_initialized)!r});dbad=Path({str(self.disk_bad)!r})
assert 'MODEL_API_KEY' not in os.environ
with open({str(self.log)!r},'a') as f:f.write(json.dumps(a)+'\\n')
p={PROJECT!r}; image={IMAGE!r}; imageid={IMAGE_ID!r}
horizon=Path({str(self.horizon)!r})
if any('approve-v2-expiring-delivery-horizon' in v for v in a):horizon.touch()
vr=Path({str(self.vector_running)!r})
if a[:1]==['compose'] and 'up' in a and a[-1]=='vector':vr.touch()
if a[:1]==['compose'] and 'stop' in a and a[-1]=='vector':vr.unlink(missing_ok=True)
if a[:2]==['context','show']:print('default')
elif a[:2]==['context','inspect']:print('unix:///var/run/docker.sock')
elif a[:1]==['info']:
 print({{"{{{{.OSType}}}}":"linux","{{{{json .SecurityOptions}}}}":"[]"}}[a[-1]])
elif a[:1]==['version']:print('28.2.0')
elif a[:2]==['image','inspect']:
 print(json.dumps([image]) if a[-1]=='{{{{json .RepoDigests}}}}' else imageid)
elif a[:1]==['pull']:pass
elif a[:1]==['inspect']:
 if a[-1]=={CID!r}:fmt=a[-2]
 else:fmt=a[-1]
 if 'State.Status' in fmt:print(json.dumps({{'status':'running','exit':0,'restarts':0}}))
 elif fmt=='{{{{json .Mounts}}}}':print(json.dumps([
  {{'Type':'volume','Name':p+'_vector-buffer','Destination':'/var/lib/vector','RW':True}},
  {{'Type':'bind','Source':os.environ['ARES_PILOT_VECTOR_CONFIG'],'Destination':'/etc/vector/pilot.toml','RW':False}}]))
 elif fmt=='{{{{json .HostConfig.Tmpfs}}}}':print('{{}}')
 elif fmt=='{{{{json .Image}}}}':print(json.dumps(imageid))
 elif fmt=='{{{{json .Config.Cmd}}}}':print(json.dumps(['--config','/etc/vector/pilot.toml','--require-healthy','true','--graceful-shutdown-limit-secs',os.environ['ARES_PILOT_VECTOR_SHUTDOWN_SECONDS']]))
 elif fmt=='{{{{json .HostConfig.LogConfig.Type}}}}':print('"none"')
 elif fmt=='{{{{json .HostConfig.PortBindings}}}}':print(json.dumps({{k:[{{'HostIp':'127.0.0.1','HostPort':os.environ['ARES_PILOT_PORT']}}] for k in ('5514/tcp','5514/udp')}}))
 else:raise AssertionError(a)
elif a[:2]==['volume','ls']:
 if dv.exists():print(p+'_vector-buffer')
elif a[:2]==['volume','create']:dv.touch()
elif a[:2]==['volume','inspect']:
 if a[2].endswith('_vector-buffer'):
  assert dv.exists()
  if 'com.ares.disk.binding' in a[-1]:print('wrong' if dbad.exists() else os.environ['ARES_PILOT_DISK_BINDING'])
  elif 'com.docker.compose.project' in a[-1]:print(p)
  elif 'com.docker.compose.volume' in a[-1]:print('vector-buffer')
  elif '.Driver' in a[-1]:print('local')
  elif '.Options' in a[-1]:print('null')
  else:raise AssertionError(a)
 else:print(p if 'com.docker.compose.project' in a[-1] else 'runtime-state')
elif a[:3]==['compose','version','--short']:print('2.38.1')
elif a[:1]==['ps']:
 owner=Path({str(self.owner)!r});service=next(x.rsplit('=',1)[1] for x in a if x.startswith('label=com.docker.compose.service='))
 if owner.exists() and owner.read_text()==service:print('a'*12)
elif a[:1]==['compose']:
 assert os.environ['COMPOSE_PROJECT_NAME']==p
 assert os.environ['ARES_STAND_NATS_PASSWORD']=={PASSWORD!r}
 assert os.environ['ARES_PILOT_VECTOR_IMAGE']==image
 assert a[a.index('--project-name')+1]==p
 assert 'wrong-project' not in a
 if 'operator' in a and 'run' in a and (a[-1]=='status' or 'allow_unconfigured_horizon=True' in a[-1]):
  activated=horizon.exists()
  st={{'source':'synthetic.audit','active':{{'bundle_id':'yes'}},'capacity':{{'max_batch':100,'max_input_bytes':4096}},'runtime':{{'accepted':0}},'scope':{{'installation_id':'test','tenant_id':'test','environment_id':'test'}},'operator_id':'test','format':'ares.local.stand/3.0.0' if activated else 'ares.local.stand/1.0.0'}}
  if activated:st['runtime']['delivery_horizon']={{'configured':True}}
  print(json.dumps(st))
 elif a[-1]=='observe':print('{{"snapshot":"synthetic-command-fixture"}}')
 elif 'vector-buffer-init' in a:di.touch()
 elif 'vector-buffer-check' in a:
  if not di.exists():sys.exit(1)
  if '--marker-only' in a:print('{{"buffer_mode":"disk","volume_binding_verified":true}}')
  else:print('{{"buffer_mode":"disk","headroom_satisfied":true,"allocated_bytes":4096}}')
 elif 'vector-buffer-metrics' in a:print('{{"buffer_mode":"disk","observed_metrics":{{"buffer_size_events":0,"buffer_received_events_total":9}}}}')
 elif a[-1]=='--check':print('pilot.dashboard_listener_verified')
 elif a[-1]=='--print-url':print('http://127.0.0.1:8765/#'+'X'*43)
 elif 'port' in a:print(os.environ['ARES_PILOT_LISTEN']+':'+os.environ['ARES_PILOT_PORT'])
 elif 'ps' in a and '-q' in a:
  if vr.exists():print({CID!r})
 elif 'ps' in a:print('fake state')
elif a[:1]==['update']:raise AssertionError(a)
else:raise AssertionError(a)
''')
        self.fake.chmod(0o700)
        self.env = {**os.environ,'PATH':str(self.bin)+':'+os.environ['PATH'],
                    'COMPOSE_PROJECT_NAME':'wrong-project','MODEL_API_KEY':'private-test-model'}
        self.env.pop('DOCKER_HOST',None);self.env.pop('DOCKER_CONTEXT',None)
        self.opts = ['--source','synthetic.audit','--port',str(self.port),'--batch-rows','8',
                     '--frame-bytes','4096','--vector-events','64','--idle-seconds','10',
                     '--http-timeout-seconds','300','--retry-attempts','20','--approve-local-processing']

    def cli(self, action, *args, success=True):
        p = subprocess.run([sys.executable, str(SCRIPT), action, str(self.root), *args],
                           env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,timeout=20)
        self.assertEqual(p.returncode,0 if success else 1,p.stderr)
        self.assertNotIn(PASSWORD.encode(),p.stdout+p.stderr)
        self.assertNotIn(b'private-test-model',p.stdout+p.stderr)
        return p

    def calls(self):
        return [json.loads(s) for s in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_literal_private_config_and_declared_policy(self):
        self.cli('configure',*self.opts)
        data = (self.root/'pilot-vector.toml').read_text()
        self.assertNotIn('${',data)
        d=tomllib.loads(data)
        self.assertFalse(d['api']['enabled'])
        self.assertEqual(d['sources']['stream']['framing']['newline_delimited']['max_length'],4096)
        self.assertEqual(d['sources']['datagrams']['max_length'],65535)
        sink=d['sinks']['local_ares']
        self.assertEqual(sink['uri'],'http://ingress:5515/v1/events')
        self.assertEqual(sink['encoding']['only_fields'],['id','raw_b64'])
        self.assertEqual(sink['request']['retry_attempts'],20)
        self.assertFalse(sink['acknowledgements']['enabled'])
        self.assertEqual(sink['buffer']['max_events'],64)
        self.assertEqual(sink['buffer']['when_full'],'block')
        self.assertEqual((self.root/'pilot.json').stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root/'pilot-vector.toml').stat().st_mode & 0o777, 0o444)
        self.assertFalse(self.calls())
        self.cli('configure',*self.opts)  # write-once idempotence
        self.cli('configure',*self.opts,'--port','5516',success=False)

    def test_public_and_unapproved_bind_denied_before_docker(self):
        for addr in ('0.0.0.0','8.8.8.8','192.0.2.1','10.2.3.4'):
            self.cli('configure',*self.opts,'--listen',addr,success=False)
        self.cli('configure',*self.opts,'--http-timeout-seconds','20',success=False)
        self.cli('configure',*self.opts[:-1],success=False)
        self.assertFalse(self.calls())
        self.cli('configure',*self.opts,'--listen','10.2.3.4','--trusted-private-link')

    def test_scripted_operator_order_pinning_preserved_state_and_no_pull_start(self):
        self.cli('configure',*self.opts)
        self.cli('install')
        receipt=json.loads((self.root/'vector-image.json').read_bytes())
        self.assertEqual(receipt,{'image':IMAGE,'id':IMAGE_ID})
        install=self.calls()
        self.assertIn(['pull',pilot.TAG],install)
        self.assertTrue(any('validate' in a and '--deny-warnings' in a for a in install))
        self.log.unlink()
        result=self.cli('start')
        self.assertIn(b'published Vector TCP listener verified',result.stdout)
        conn,_=self.listener.accept()
        with conn:self.assertEqual(conn.recv(1),b'')
        calls=self.calls();cmds=[a[a.index('--profile')+6:] for a in calls if a[:1]==['compose']]
        self.assertFalse(any('pull' in a and 'never' not in a for a in calls))
        self.assertFalse(any('build' in a for a in cmds))
        self.assertTrue(any('up' in a and '--no-recreate' in a and a[-1]=='nats' for a in calls))
        self.assertLess(next(i for i,a in enumerate(calls) if a[-1]=='--check'),
                        next(i for i,a in enumerate(calls) if a[-2:]==['worker','vector']))
        self.assertTrue(any('port' in a and 'tcp' in a for a in calls))
        self.assertTrue(any('port' in a and 'udp' in a for a in calls))
        self.assertTrue(any(a[:1]==['inspect'] and a[-1]==CID for a in calls))
        self.cli('status')
        u=self.cli('url');self.assertIn(b'http://127.0.0.1:8765/#',u.stdout)
        self.cli('stop')
        calls=self.calls()
        self.assertFalse(any('down' in a or '--volumes' in a or ('stop' in a and 'nats' in a) for a in calls))
        self.assertEqual([a[-1] for a in calls if 'stop' in a],['vector','dashboard'])

    def test_readiness_failure_closed_and_state_only(self):
        config={'listen':'127.0.0.1','port':self.port}
        def compose(*args,**kwargs):
            if args[0]=='ps':return CID.encode()
            if args[0]=='port':return ('127.0.0.1:'+str(self.port)).encode()
            self.fail(args)
        with patch.object(pilot,'run',return_value=b'{"status":"restarting","exit":78,"restarts":2}'):
            with self.assertRaisesRegex(pilot.PilotError,'pilot.vector_state=restarting;exit=78;restarts=2'):
                pilot.vector_ready(compose,{},config,wait_seconds=.05)
        # Exact closed port, no traffic submitted.
        self.listener.close()
        with patch.object(pilot,'run',return_value=b'{"status":"running","exit":0,"restarts":0}'):
            with self.assertRaisesRegex(pilot.PilotError,'pilot.vector_tcp_unready'):
                pilot.vector_ready(compose,{},config,wait_seconds=.05)

    def test_rejects_mismatched_port_and_production_diagnostics(self):
        config={'listen':'127.0.0.1','port':self.port}
        def compose(*args,**kwargs):
            if args[0]=='ps':return CID.encode()
            if args[0]=='port':return b'0.0.0.0:5514'
            self.fail(args)
        with patch.object(pilot,'run',return_value=b'{"status":"running","exit":0,"restarts":0}'):
            with self.assertRaisesRegex(pilot.PilotError,'pilot.vector_port_mapping'):
                pilot.vector_ready(compose,{},config,wait_seconds=.05)
        self.cli('configure',*self.opts)
        self.cli('install')
        self.env.pop('GITHUB_ACTIONS',None)
        r=self.cli('start','--ci-synthetic-startup-diagnostics',success=False)
        self.assertIn(b'pilot.ci_diagnostics_requires_fresh_synthetic_stand',r.stderr)

    def test_ci_diagnostic_overlay_only_after_baseline_validation(self):
        # Regression: Docker local logging rejects compression with max-file=1.
        self.assertIn("options: {max-size: '1m', max-file: '1', compress: 'false'}",
                      (pilot.REPO/'compose.stand-pilot-ci.yaml').read_text())
        self.assertIn('logging: {driver: none}',
                      (pilot.REPO/'compose.stand-pilot.yaml').read_text())
        # Vector 0.64 requires an explicit Boolean argument, not a bare switch.
        self.assertIn("command: [--config, /etc/vector/pilot.toml, --require-healthy, 'true']",
                      (pilot.REPO/'compose.stand-pilot.yaml').read_text())
        self.cli('configure',*self.opts)
        self.cli('install')
        self.log.unlink()
        self.env['GITHUB_ACTIONS']='true'
        self.cli('start','--ci-synthetic-startup-diagnostics')
        calls=self.calls()
        validation=next(a for a in calls if 'validate' in a)
        overlay=str(pilot.REPO/'compose.stand-pilot-ci.yaml')
        self.assertNotIn(overlay, validation)
        self.assertNotIn(overlay,next(a for a in calls if a[-2:]==['dashboard','ingress']))
        self.assertIn(overlay,next(a for a in calls if 'config' in a and '--quiet' in a))
        self.assertIn(overlay,next(a for a in calls if a[-2:]==['worker','vector']))
        conn,_=self.listener.accept()
        with conn:self.assertEqual(conn.recv(1),b'')

    def test_ci_failure_output_redacts_and_normal_failure_remains_closed(self):
        args=[sys.executable,'-c',
              'import sys; print("actual failing command details "+sys.argv[1]); '
              'print("Authorization: Bearer private-token",file=sys.stderr);sys.exit(1)',PASSWORD]
        script='import sys,importlib.util; s=importlib.util.spec_from_file_location("p",sys.argv[1]); p=importlib.util.module_from_spec(s);s.loader.exec_module(p);p.run(sys.argv[3:],ci_failure_password=sys.argv[2] if sys.argv[2] else None)'
        for diagnostic in (True,False):
            r=subprocess.run([sys.executable,'-c',script,str(SCRIPT),PASSWORD if diagnostic else '',*args],
                             capture_output=True,timeout=10)
            self.assertNotEqual(r.returncode,0)
            self.assertNotIn(PASSWORD.encode(),r.stderr)
            self.assertNotIn(b'private-token',r.stderr)
            self.assertEqual(b'actual failing command details' in r.stderr,diagnostic)

    def test_explicit_v2_config_activation_and_overlay(self):
        self.cli('configure',*self.opts)
        self.cli('configure',*self.opts,'--delivery-v2')
        self.assertIn('/v1/events',(self.root/'pilot-vector.toml').read_text())
        v2=tomllib.loads((self.root/'pilot-vector-v2.toml').read_text())
        self.assertEqual(v2['sinks']['local_ares']['uri'],'http://ingress:5515/v2/events')
        self.assertEqual(v2['sinks']['local_ares']['encoding']['only_fields'],['id','received_at_ms','raw_b64'])
        self.cli('install','--delivery-v2')
        self.cli('start','--delivery-v2',success=False)
        self.cli('activate-horizon','--delivery-v2','--delivery-horizon-seconds','20','--clock-skew-seconds','2','--min-completed-age-seconds','3','--max-tombstones','40','--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
        self.cli('start','--delivery-v2')
        conn,_=self.listener.accept()
        with conn:self.assertEqual(conn.recv(1),b'')
        self.cli('start',success=False) # V1 cannot restart a V3 stand.
        overlay=str(pilot.REPO/'compose.stand-pilot-v2.yaml')
        self.assertTrue(any(overlay in a and 'validate' in a for a in self.calls()))
        self.assertTrue(any(overlay in a and a[-2:]==['dashboard','ingress'] for a in self.calls()))
        self.assertTrue(any('approve-v2-expiring-delivery-horizon' in ' '.join(a) for a in self.calls()))

    def disk_opts(self):
        opts=self.opts[:];i=opts.index('--vector-events');del opts[i:i+2]
        return opts+['--delivery-v2','--disk-buffer','--approve-persistent-raw-buffer',
                     '--vector-disk-bytes','268435488','--disk-headroom-bytes','1048576',
                     '--vector-shutdown-seconds','20','--docker-stop-seconds','30']

    def test_disk_requires_explicit_persistence_and_fresh_v2(self):
        opts=self.disk_opts()
        for bad in (opts[:opts.index('--delivery-v2')]+opts[opts.index('--delivery-v2')+1:],
                    [x for x in opts if x!='--approve-persistent-raw-buffer'],
                    opts+['--vector-disk-bytes','268435487'],
                    opts+['--disk-headroom-bytes','0'],
                    opts+['--docker-stop-seconds','20']):
            self.cli('configure',*bad,success=False)
        self.assertFalse((self.root/pilot.DISK_POLICY).exists())
        self.assertFalse(self.calls())
        self.cli('configure',*self.opts)
        self.cli('configure',*opts,success=False)
        self.assertFalse((self.root/pilot.DISK_POLICY).exists())

    def test_disk_external_volume_install_identity_and_no_memory_fallback(self):
        opts=self.disk_opts();flags=['--delivery-v2','--disk-buffer']
        self.cli('configure',*opts)
        d=tomllib.loads((self.root/'pilot-vector-v2-disk.toml').read_text())
        self.assertEqual(d['sinks']['local_ares']['buffer'],{'type':'disk','max_size':268435488,'when_full':'block'})
        self.assertEqual(d['sinks']['private_metrics_export']['address'],'127.0.0.1:9598')
        self.assertFalse((self.root/'pilot-v2.json').exists())
        self.cli('configure',*opts);self.cli('configure',*self.opts,success=False)
        self.cli('install','--delivery-v2',success=False)
        self.assertFalse(self.calls())
        self.cli('install',*flags)
        self.assertTrue(any(a[:2]==['volume','create'] for a in self.calls()))
        self.assertTrue(self.disk_initialized.exists())
        self.assertTrue((self.root/'pilot-v2-disk-ready.json').exists())
        self.cli('activate-horizon',*flags,'--delivery-horizon-seconds','20','--clock-skew-seconds','2','--min-completed-age-seconds','3','--max-tombstones','40','--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
        self.cli('start',*flags)
        conn,_=self.listener.accept()
        with conn:self.assertEqual(conn.recv(1),b'')
        self.cli('status',*flags)
        self.cli('drain',*flags,'--approve-sources-quiesced','--wait-seconds','5')
        self.cli('stop',*flags)
        calls=self.calls();self.assertTrue(any(a[-2:]==['worker','vector'] and '--no-recreate' in a for a in calls))
        self.assertTrue(any(a[-4:]==['stop','--timeout','30','vector'] for a in calls))
        self.assertEqual(sum(a[:2]==['volume','create'] for a in calls),1)
        self.assertFalse(any('down' in a or '--volumes' in a for a in calls))
        self.disk_bad.touch();self.cli('start',*flags,success=False);self.disk_bad.unlink()
        self.disk_volume.unlink();self.cli('start',*flags,success=False)
        self.cli('install',*flags,success=False)
        self.assertEqual(sum(a[:2]==['volume','create'] for a in self.calls()),1)

    def test_explicit_control_profile_no_implicit_worker_switch(self):
        flags=['--delivery-v2','--disk-buffer'];control=flags+['--control-profile']
        self.cli('configure',*self.disk_opts());self.cli('install',*flags)
        self.cli('activate-horizon',*flags,'--delivery-horizon-seconds','20','--clock-skew-seconds','2','--min-completed-age-seconds','3','--max-tombstones','40','--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete')
        (self.root/'k01-secrets').mkdir(mode=0o700)
        cfg=self.root/'control-config.json';cfg.write_text('{}');cfg.chmod(0o600)
        for owner,opts in [('worker',control),('stand-control',flags),('k01-supervisor',control)]:
            self.log.write_text('');self.owner.write_text(owner);self.cli('start',*opts,success=False)
            self.assertFalse(any('up' in c or 'stop' in c or 'build' in c for c in self.calls()))
        self.owner.unlink();self.log.write_text('');self.cli('start','--control-profile',success=False);self.assertEqual(self.calls(),[])
        def child(name,action,root,env,**kwargs):
            self.assertNotIn('MODEL_API_KEY',env)
            self.assertEqual(root,self.root)
            with self.log.open('a') as f:f.write(json.dumps([name,action])+'\n')
            return b'{"provider_mode":"local_provider_unconfigured"}\n'
        self.log.write_text('')
        with patch.dict(os.environ,self.env,clear=True),patch.object(pilot,'control_script',side_effect=child):
            self.assertEqual(pilot.main(['start',str(self.root),*control]),0)
        conn,_=self.listener.accept()
        with conn:self.assertEqual(conn.recv(1),b'')
        calls=self.calls()
        i=calls.index(['stand-k01.py','start']);j=next(n for n,c in enumerate(calls) if 'up' in c and c[-1]=='nats')
        k=next(n for n,c in enumerate(calls) if 'up' in c and c[-2:]==['dashboard','ingress'])
        l=calls.index(['stand-control.py','start']);m=next(n for n,c in enumerate(calls) if 'up' in c and c[-1]=='vector')
        self.assertTrue(i<j<k<l<m)
        self.assertFalse(any('up' in c and 'worker' in c[ c.index('up')+1:] for c in calls))
        self.assertFalse(any('stop' in c or 'down' in c for c in calls))
        def unready(name,action,root,env,**kwargs):
            if name=='stand-control.py' and action=='start':raise pilot.PilotError('synthetic_control_unready')
            return child(name,action,root,env,**kwargs)
        self.log.write_text('')
        with patch.dict(os.environ,self.env,clear=True),patch.object(pilot,'control_script',side_effect=unready):
            self.assertEqual(pilot.main(['start',str(self.root),*control]),1)
        self.assertFalse(any('up' in c and c[-1]=='vector' for c in self.calls()))
        self.assertFalse(any('stop' in c or 'down' in c for c in self.calls()))
        self.log.write_text('')
        with patch.dict(os.environ,self.env,clear=True),patch.object(pilot,'control_script',side_effect=child):
            self.assertEqual(pilot.main(['stop',str(self.root),*control]),0)
        calls=self.calls();self.assertIn(['stand-control.py','stop'],calls)
        self.assertTrue(any(c[-4:]==['stop','--timeout','30','vector'] for c in calls))
        self.assertFalse(any('down' in c or '--volumes' in c or ('stop' in c and 'worker' in c[c.index('stop')+1:]) for c in calls))

    def test_tampered_config_fails_before_docker(self):
        self.cli('configure',*self.opts);f=self.root/'pilot-vector.toml'
        f.chmod(0o600);f.write_text('tampered')
        self.cli('install',success=False)
        self.assertFalse(self.calls())


if __name__=='__main__':unittest.main()
