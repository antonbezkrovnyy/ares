"""Persistent control host launcher fixture against exact scripted Docker state."""
import json,os,subprocess,sys,unittest
from pathlib import Path
import test_stand_k01 as support

SCRIPT=Path(__file__).resolve().parents[1]/'stand-control.py'
class PersistentLauncherTests(unittest.TestCase):
    def setUp(self):
        f=support.LauncherTests('test_explicit_init_install_provision_verified_lifecycle');f.setUp();self.addCleanup(f.doCleanups);self.f=f
        f.cli('init');f.cli('install');f.vol.touch();f.state.touch();f.pre.write_text('active')
        self.worker=f.root/'worker';self.bad=f.root/'bad-control';self.state=f.root/'control-fake-state.json';fake=f.bin/'docker'
        self.state.write_text(json.dumps({'created':[],'running':[],'run':0,'namespace':None}))
        pins={'pg':('postgres@sha256:'+'1'*64,'sha256:'+'2'*64),'server':('temporalio/server@sha256:'+'3'*64,'sha256:'+'4'*64),'admin':('temporalio/admin-tools@sha256:'+'5'*64,'sha256:'+'6'*64)}
        tags={'postgres:16.16-bookworm':'pg','temporalio/server:1.33.0':'server','temporalio/admin-tools:1.33.0':'admin'}
        script=f'''#!{sys.executable}
import json,os,sys
from pathlib import Path
a=sys.argv[1:];p={support.PROJECT!r};root=Path({str(f.root)!r});state=Path({str(self.state)!r});st=json.loads(state.read_text())
assert 'MODEL_API_KEY' not in os.environ and 'ARES_STAND_K01_POSTGRES_DSN' not in os.environ
with open({str(f.log)!r},'a') as log:log.write(json.dumps(a)+'\\n')
pins={pins!r};tags={tags!r};ids={{'k01-db':{support.CID!r},'temporal-db':'1'*64,'temporal':'2'*64,'stand-control':'3'*64}};operator='sha256:'+'7'*64
ns={{'namespace':'ares-control-'+p,'id':'namespace-id','retention_seconds':86400,'grpc_health':'verified'}}
def save():state.write_text(json.dumps(st))
if a[:2]==['context','show']:print('default')
elif a[:2]==['context','inspect']:print('unix:///var/run/docker.sock')
elif a[:1]==['info']:print({{"{{{{.OSType}}}}":"linux","{{{{json .SecurityOptions}}}}":"[]"}}[a[-1]])
elif a[:1]==['version']:print('28.2.0')
elif a[:1]==['pull']:pass
elif a[:2]==['image','inspect']:
 image=a[2];values=pins[tags[image]] if image in tags else next((v for v in pins.values() if image==v[0]),None)
 if image=={support.IMAGE!r}:values=({support.IMAGE!r},{support.IMAGE_ID!r})
 if image==p+'-operator':values=(image,operator)
 assert values is not None,image
 print(json.dumps([values[0]]) if 'RepoDigests' in a[-1] else values[1])
elif a[:2]==['volume','ls']:
 if 'temporal-db' in st['created']:print(p+'_temporal-db-state')
elif a[:2]==['volume','inspect']:
 name=a[2][len(p)+1:]
 if name=='temporal-db-state' and 'temporal-db' not in st['created']:sys.exit(1)
 print(p if 'com.docker.compose.project' in a[-1] else name)
elif a[:1]==['ps']:
 service=next(x.rsplit('=',1)[1] for x in a if x.startswith('label=com.docker.compose.service='))
 if (service=='worker' and Path({str(self.worker)!r}).exists()) or service in st['running']:print('a'*12)
elif a[:1]==['inspect']:
 service=next(k for k,v in ids.items() if v==a[1]);sd=root/'control-secrets';ksd=root/'k01-secrets'
 def mount(name,dest,rw=False,kind='bind'):return {{'Type':kind,'Name' if kind=='volume' else 'Source':str(name),'Destination':dest,'RW':rw}}
 mounts={{'k01-db':[mount(p+'_k01-data','/var/lib/postgresql/data',True,'volume'),mount(ksd/'admin','/run/k01/admin')],
 'temporal-db':[mount(p+'_temporal-db-state','/var/lib/postgresql/data',True,'volume'),mount(sd/'admin','/run/temporal/admin')],
 'temporal':[mount(sd/'runtime','/run/temporal/runtime'),mount(Path({str(SCRIPT.parents[1])!r})/'deploy/temporal-stand.yaml','/etc/temporal/config/dynamicconfig/stand.yaml')],
 'stand-control':[mount(p+'_runtime-state','/var/lib/ares',True,'volume'),mount(ksd/'app','/run/k01/app'),mount(root/'control-config.json','/run/ares-control/config.json')]}}
 nets={{'k01-db':['k01'],'temporal-db':['temporal-pg'],'temporal':['temporal-pg','temporal-control'],'stand-control':['k01','temporal-control']}}
 iid={{'k01-db':{support.IMAGE_ID!r},'temporal-db':pins['pg'][1],'temporal':pins['server'][1],'stand-control':operator}}[service]
 d={{'{{{{json .Image}}}}':iid,'{{{{json .HostConfig.PortBindings}}}}':None,'{{{{json .Mounts}}}}':mounts[service],'{{{{json .NetworkSettings.Networks}}}}':{{p+'_'+n:{{}} for n in nets[service]}},'{{{{json .Config.User}}}}':'65532:65532','{{{{json .HostConfig.ReadonlyRootfs}}}}':True,'{{{{json .Config.Entrypoint}}}}':['python','-m','ares_core.stand_temporal_compose'],'{{{{json .Config.Cmd}}}}':['run'],'{{{{json .State.Running}}}}':service in st['running']}}
 if service=='stand-control' and Path({str(self.bad)!r}).exists():d['{{{{json .HostConfig.PortBindings}}}}']={{'1/tcp':[{{'HostIp':'0.0.0.0','HostPort':'1'}}]}}
 print(json.dumps(d[a[-1]]))
elif a[:1]==['compose']:
 assert os.environ['COMPOSE_PROJECT_NAME']==p and 'ambient-project' not in a
 if 'up' in a:
  service=a[-1]
  if service not in st['created']:st['created'].append(service)
  if service not in st['running']:
   st['running'].append(service)
   if service=='stand-control':st['run']+=1
  save()
 elif 'stop' in a:
  for service in ids:
   if service in a[a.index('stop')+1:] and service in st['running']:st['running'].remove(service)
  save()
 elif 'ps' in a and '-q' in a:
  service=a[-1]
  if service=='k01-db' or service in st['created']:print(ids[service])
 elif 'ps' in a:print('fake state')
 elif 'run' in a:
  if 'k01-research' in a and a[-1]=='verify':print('{{"backend":"postgres","binding":"verified"}}')
  elif a[-1]=='temporal-bootstrap':print('{{"temporal_database_roles":"verified"}}')
  elif a[-1]=='verify-empty-bootstrap':
   assert 'temporal-bootstrap' in a and '--entrypoint' in a
   if st.get('empty_bootstrap'):print('{{"temporal_database_roles":"verified","schema":"not_migrated","empty_bootstrap":true}}')
   else:sys.exit(1)
  elif a[-1]=='temporal-schema':pass
  elif a[-1]=='namespace-register':st['namespace']=ns;save();print(json.dumps(ns))
  elif a[-1]=='namespace-verify':assert st['namespace'];print(json.dumps(st['namespace']))
  elif 'stand-control' in a and a[-1]=='status':
   record=None if st['run']==0 else {{'run_id':str(st['run']),'recorded_polls':1,'stopped':'stand-control' not in st['running'],'provider_mode':'local_provider_unconfigured'}}
   print(json.dumps({{'control':{{'latest_recorded':record}},'temporal':st['namespace'],'provider_mode':'local_provider_unconfigured'}}))
  else:raise AssertionError(a)
 elif 'config' in a:pass
 else:raise AssertionError(a)
else:raise AssertionError(a)
'''
        fake.write_text(script);fake.chmod(0o700);f.log.unlink(missing_ok=True)
        self.opts=('--collect-poll-seconds','1','--collect-limit','32','--temporal-poll-seconds','3','--max-ticks','64','--activity-timeout-seconds','780','--docker-stop-seconds','900','--retention-seconds','86400')
    def cli(self,action,*args,ok=True):
        p=subprocess.run([sys.executable,str(SCRIPT),action,str(self.f.root),*args],env=self.f.env,capture_output=True,timeout=30)
        self.assertEqual(p.returncode,0 if ok else 1,p.stderr)
        self.assertNotIn(support.NATS.encode(),p.stdout+p.stderr);self.assertNotIn(b'private-test',p.stdout+p.stderr)
        return p
    def test_explicit_fresh_provision_start_restart_stop(self):
        self.cli('init',*self.opts);self.assertFalse(self.f.calls());self.cli('init',*self.opts)
        self.cli('install');self.cli('provision','--approve-fresh-temporal');self.cli('provision','--approve-fresh-temporal',ok=False)
        cfg=self.f.root/'control-config.json';saved=cfg.read_bytes();doc=json.loads(saved);doc['poll_limits']['collect_limit']=31;cfg.chmod(0o600);cfg.write_text(json.dumps(doc));cfg.chmod(0o444)
        self.assertIn(b'receipt_identity',self.cli('start',ok=False).stderr)
        cfg.chmod(0o600);cfg.write_bytes(saved);cfg.chmod(0o444)
        self.worker.touch();self.assertIn(b'existing_worker_must_be_stopped_by_owner',self.cli('start',ok=False).stderr);self.worker.unlink()
        self.cli('start');self.assertIn(b'fresh recorded poll verified',self.cli('start').stdout)
        self.cli('status');self.cli('stop');self.cli('stop-services');self.cli('start');self.cli('stop')
        calls=self.f.calls();self.assertEqual(sum('temporal-bootstrap'==x[-1] for x in calls),1)
        self.assertEqual(sum('temporal-schema'==x[-1] for x in calls),1)
        self.assertTrue(all('--no-recreate' in x for x in calls if 'up' in x))
        self.assertFalse(any('down' in x or '--volumes' in x or ('stop' in x and ('worker' in x or 'k01-db' in x or 'nats' in x)) for x in calls))
        self.bad.touch();self.assertIn(b'container_image_or_ports',self.cli('start',ok=False).stderr)
    def test_partial_volume_and_config_changes_fail_closed(self):
        self.cli('init',*self.opts);self.cli('install');st=json.loads(self.state.read_text());st['created']=['temporal-db'];self.state.write_text(json.dumps(st))
        self.assertIn(b'temporal_volume_not_fresh',self.cli('provision','--approve-fresh-temporal',ok=False).stderr)
        self.assertFalse(any('temporal-bootstrap' in x for x in self.f.calls()))

    def test_explicit_resume_only_after_verified_empty_bootstrap(self):
        self.cli('init',*self.opts);self.cli('install')
        st=json.loads(self.state.read_text());st['created']=['temporal-db'];st['running']=['temporal-db'];self.state.write_text(json.dumps(st))
        denied=subprocess.run([sys.executable,str(SCRIPT),'resume-provision',str(self.f.root)],env=self.f.env,capture_output=True,timeout=30)
        self.assertEqual(denied.returncode,2);self.assertIn(b'--approve-empty-temporal-resume',denied.stderr)
        self.cli('resume-provision','--approve-empty-temporal-resume',ok=False)
        self.assertFalse(any(x[-1]=='temporal-schema' for x in self.f.calls()))
        st['empty_bootstrap']=True;self.state.write_text(json.dumps(st));self.cli('resume-provision','--approve-empty-temporal-resume')
        receipt=(self.f.root/'control-provisioned.json').read_bytes();self.cli('verify-provision');self.assertEqual((self.f.root/'control-provisioned.json').read_bytes(),receipt)
        self.cli('resume-provision','--approve-empty-temporal-resume',ok=False)
        calls=self.f.calls();self.assertEqual(sum(x[-1]=='temporal-schema' for x in calls),1)
        self.assertFalse(any(x[-1]=='temporal-bootstrap' for x in calls))
        self.assertFalse(any('down' in x or '--volumes' in x for x in calls))
    def test_resume_existing_server_refused_before_schema(self):
        self.cli('init',*self.opts);self.cli('install')
        st=json.loads(self.state.read_text());st.update(created=['temporal-db','temporal'],running=['temporal-db','temporal'],empty_bootstrap=True);self.state.write_text(json.dumps(st))
        self.assertIn(b'resume_existing_server',self.cli('resume-provision','--approve-empty-temporal-resume',ok=False).stderr)
        self.assertFalse(any(x[-1] in ('temporal-schema','verify-empty-bootstrap') for x in self.f.calls()))

if __name__=='__main__':unittest.main()
