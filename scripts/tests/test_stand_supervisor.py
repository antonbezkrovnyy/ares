"""Actual host supervisor launcher using scripted Docker; no container claim."""
import hashlib,json,os,subprocess,sys,unittest
from pathlib import Path
import test_stand_k01 as support

SCRIPT=Path(__file__).resolve().parents[1]/'stand-supervisor.py'

class SupervisorLauncherTests(unittest.TestCase):
    def setUp(self):
        f=support.LauncherTests('test_explicit_init_install_provision_verified_lifecycle');f.setUp();self.addCleanup(f.doCleanups);self.f=f
        f.cli('init');f.cli('install');f.vol.touch();f.state.touch();f.pre.write_text('active')
        self.approved=f.root/'approved';self.worker=f.root/'worker';self.container=f.root/'supervisor-container';fake=f.bin/'docker'
        s=fake.read_text();needle="elif a[:1]==['compose']:"
        s=s.replace(needle,f"elif a[:1]==['ps']:\n if Path({str(self.worker)!r}).exists():print('a'*12)\n"+needle,1)
        mounts=[{'Type':'volume','Name':support.PROJECT+'_runtime-state','Destination':'/var/lib/ares','RW':True},{'Type':'bind','Source':str(f.root/'k01-secrets'/'app'),'Destination':'/run/k01/app','RW':False}]
        inspected={'{{json .Image}}':support.IMAGE_ID,'{{json .HostConfig.PortBindings}}':None,'{{json .Mounts}}':mounts,'{{json .NetworkSettings.Networks}}':{support.PROJECT+'_k01':{}},'{{json .Config.User}}':'65532:65532','{{json .HostConfig.ReadonlyRootfs}}':True,'{{json .Config.Entrypoint}}':['python','/opt/ares/tests/stand_supervisor_container_check.py'],'{{json .Config.Cmd}}':['run','--poll-seconds','1']}
        s=s.replace("elif a[:1]==['inspect']:",f"elif a[:1]==['inspect'] and a[1]=='f'*64:\n print(json.dumps({inspected!r}[a[-1]]))\nelif a[:1]==['inspect']:",1)
        s=s.replace(" if 'up' in a:vol.touch();state.touch()",f" if 'up' in a:\n  vol.touch();state.touch()\n  if a[-1]=='k01-supervisor':Path({str(self.container)!r}).touch()",1)
        s=s.replace(" elif 'ps' in a and '-q' in a:",f" elif 'ps' in a and '-q' in a and a[-1]=='k01-supervisor':\n  if Path({str(self.container)!r}).exists():print('f'*64)\n elif 'ps' in a and '-q' in a:",1)
        needle="  if a[-1]=='preflight':"
        addition=f'''  if 'k01-supervisor-admin' in a:
   flag=Path({str(self.approved)!r})
   if 'approve-stdin' in a:
    import hashlib
    body=sys.stdin.buffer.read();assert hashlib.sha256(body).hexdigest()==a[a.index('approve-stdin')+1]
    assert b'SYNTHETIC_PRIVATE_POLICY' in body;flag.touch()
   elif 'revoke' in a:flag.unlink(missing_ok=True)
   print(json.dumps({{'supervisor':{{'enabled':flag.exists(),'source':'synthetic.audit','phase':'awaiting_evidence' if flag.exists() else 'disabled'}},'provider_mode':'local_provider_unconfigured','this_invocation_dispatch_authorized':False}}))
  elif a[-1]=='preflight':'''
        assert needle in s;s=s.replace(needle,addition,1);fake.write_text(s);fake.chmod(0o700)
        f.log.unlink(missing_ok=True)
    def cli(self,action,*args,ok=True):
        p=subprocess.run([sys.executable,str(SCRIPT),action,str(self.f.root),*args],env=self.f.env,capture_output=True,timeout=30)
        self.assertEqual(p.returncode,0 if ok else 1,p.stderr)
        self.assertNotIn(support.NATS.encode(),p.stdout+p.stderr);self.assertNotIn(b'private-test',p.stdout+p.stderr)
        self.assertNotIn(b'SYNTHETIC_PRIVATE_POLICY',p.stdout+p.stderr)
        return p
    def approve(self):
        path=self.f.root/'policy.json';body=b'{"fixture":"SYNTHETIC_PRIVATE_POLICY"}';path.write_bytes(body);path.chmod(0o600)
        self.cli('approve','--policy',str(path),'--sha256',hashlib.sha256(body).hexdigest(),'--approve-synthetic-supervision')
    def test_explicit_approval_status_start_restart_stop(self):
        self.approve();self.assertTrue(self.approved.exists())
        self.assertIn(b'local_provider_unconfigured',self.cli('status').stdout)
        args=('--poll-seconds','1','--approve-synthetic-supervision')
        self.assertIn(b'local_provider_unconfigured',self.cli('start',*args,ok=False).stderr)
        self.f.env.pop('GITHUB_ACTIONS',None)
        self.assertIn(b'ci_synthetic_only',self.cli('start',*args,'--ci-synthetic-peer',ok=False).stderr)
        self.f.env['GITHUB_ACTIONS']='true';self.worker.touch()
        self.assertIn(b'worker_must_be_stopped',self.cli('start',*args,'--ci-synthetic-peer',ok=False).stderr)
        self.worker.unlink();self.cli('start',*args,'--ci-synthetic-peer');self.cli('start',*args,'--ci-synthetic-peer');self.cli('stop');self.cli('revoke','--approve')
        self.assertFalse(self.approved.exists());calls=self.f.calls()
        self.assertTrue(any('approve-stdin' in x for x in calls));self.assertNotIn('SYNTHETIC_PRIVATE_POLICY',str(calls))
        self.assertEqual(sum('up' in x and x[-1]=='k01-supervisor' for x in calls),2)
        self.assertTrue(all('--no-recreate' in x and '--pull' in x and 'never' in x for x in calls if 'up' in x))
        self.assertFalse(any('pull' in x and 'never' not in x or 'down' in x or '--volumes' in x or ('stop' in x and x[-1]!='k01-supervisor') for x in calls))
    def test_policy_hash_and_private_permissions_rejected(self):
        path=self.f.root/'policy.json';path.write_text('{}');path.chmod(0o600)
        self.cli('approve','--policy',str(path),'--sha256','0'*64,'--approve-synthetic-supervision',ok=False)
        self.assertFalse(any('approve-stdin' in x for x in self.f.calls()))
        path.chmod(0o644);self.cli('approve','--policy',str(path),'--sha256',hashlib.sha256(path.read_bytes()).hexdigest(),'--approve-synthetic-supervision',ok=False)
        self.assertFalse(any('approve-stdin' in x for x in self.f.calls()))

if __name__=='__main__':unittest.main()
