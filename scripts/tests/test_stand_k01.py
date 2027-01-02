"""Actual stand-k01 host launcher against scripted Docker, no daemon claim."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT=Path(__file__).resolve().parents[1]/'stand-k01.py'
PROJECT='ares-stand-'+'a'*16
NATS='b'*48
IMAGE='postgres@sha256:'+'c'*64
IMAGE_ID='sha256:'+'d'*64
CID='e'*64


class LauncherTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)/'stand';self.root.mkdir(mode=0o700)
        env=self.root/'stand.env';env.write_text(f'ARES_STAND_PROJECT={PROJECT}\nARES_STAND_NATS_PASSWORD={NATS}\n');env.chmod(0o600)
        self.bin=Path(temp.name)/'bin';self.bin.mkdir()
        self.log=Path(temp.name)/'calls';self.state=Path(temp.name)/'running'
        self.pre=Path(temp.name)/'preflight';self.pre.write_text('fresh')
        self.vol=Path(temp.name)/'volume'
        self.bad=Path(temp.name)/'bad'
        fake=self.bin/'docker'
        fake.write_text('#!'+sys.executable+'\n'+f'''
import json,os,sys
from pathlib import Path
a=sys.argv[1:]
assert 'MODEL_API_KEY' not in os.environ and 'ARES_STAND_K01_POSTGRES_DSN' not in os.environ
with open({str(self.log)!r},'a') as f:f.write(json.dumps(a)+'\\n')
p={PROJECT!r}; iid={IMAGE_ID!r}; image={IMAGE!r}; cid={CID!r}
state=Path({str(self.state)!r});pre=Path({str(self.pre)!r});vol=Path({str(self.vol)!r});bad=Path({str(self.bad)!r})
if a[:2]==['context','show']:print('default')
elif a[:2]==['context','inspect']:print('unix:///var/run/docker.sock')
elif a[:1]==['info']:print({{"{{{{.OSType}}}}":"linux","{{{{json .SecurityOptions}}}}":"[]"}}[a[-1]])
elif a[:1]==['version']:print('28.2.0')
elif a[:2]==['image','inspect']:print(json.dumps([image]) if a[-1]=='{{{{json .RepoDigests}}}}' else iid)
elif a[:1]==['pull']:pass
elif a[:2]==['volume','ls']:
 if vol.exists():print(p+'_k01-data')
elif a[:2]==['volume','inspect']:
 if a[2].endswith('_k01-data') and not vol.exists():sys.exit(1)
 name=a[2][len(p)+1:]
 print(p if 'com.docker.compose.project' in a[-1] else name)
elif a[:1]==['inspect']:
 sd=str(Path({str(self.root)!r})/'k01-secrets')
 d={{'{{{{json .Image}}}}':iid,'{{{{json .HostConfig.PortBindings}}}}':None,
    '{{{{json .Mounts}}}}':[{{'Type':'volume','Name':p+'_k01-data','Destination':'/var/lib/postgresql/data','RW':True}},
                           {{'Type':'bind','Source':sd+'/admin','Destination':'/run/k01/admin','RW':False}}],
    '{{{{json .NetworkSettings.Networks}}}}':{{p+'_k01':{{}}}}}}
 if bad.exists():d['{{{{json .HostConfig.PortBindings}}}}']={{'5432/tcp':[{{'HostIp':'0.0.0.0','HostPort':'5432'}}]}}
 print(json.dumps(d[a[-1]]))
elif a[:1]==['compose']:
 assert os.environ['COMPOSE_PROJECT_NAME']==p and os.environ['ARES_STAND_NATS_PASSWORD']=={NATS!r}
 assert os.environ['ARES_K01_PG_IMAGE']==image
 assert a[a.index('--project-name')+1]==p and 'ambient-project' not in a
 if 'up' in a:vol.touch();state.touch()
 elif 'ps' in a and '-q' in a:
  if state.exists():print(cid)
 elif 'ps' in a:print('fake state')
 elif 'run' in a:
  if a[-1]=='preflight':print(json.dumps({{'state':pre.read_text()}}))
  elif a[-1]=='configure':pre.write_text('active');print('{{"state":"active"}}')
  elif a[-1]=='verify':print('{{"backend":"postgres","binding":"verified"}}')
  elif a[-1]=='k01-setup':print('{{"migration":"verified"}}')
  else:raise AssertionError(a)
elif a[:1]==['update']:raise AssertionError(a)
else:raise AssertionError(a)
''')
        fake.chmod(0o700)
        self.env={**os.environ,'PATH':str(self.bin)+':'+os.environ['PATH'],
                  'COMPOSE_PROJECT_NAME':'ambient-project','MODEL_API_KEY':'private-test-model',
                  'ARES_STAND_K01_POSTGRES_DSN':'private-test-dsn'}
        self.env.pop('DOCKER_HOST',None);self.env.pop('DOCKER_CONTEXT',None)
    def cli(self,action,*args,ok=True):
        p=subprocess.run([sys.executable,str(SCRIPT),action,str(self.root),*args],env=self.env,
                         capture_output=True,timeout=20)
        self.assertEqual(p.returncode,0 if ok else 1,p.stderr)
        self.assertNotIn(NATS.encode(),p.stdout+p.stderr)
        self.assertNotIn(b'private-test',p.stdout+p.stderr)
        sd=self.root/'k01-secrets'
        if sd.exists():
            for f in sd.iterdir():
                if f.is_file():self.assertNotIn(f.read_bytes().strip(),p.stdout+p.stderr)
        return p
    def calls(self):
        return [json.loads(s) for s in self.log.read_text().splitlines()] if self.log.exists() else []
    def test_explicit_init_install_provision_verified_lifecycle(self):
        self.cli('init');sd=self.root/'k01-secrets';self.assertEqual(sd.stat().st_mode&0o777,0o700)
        before={x.name:x.read_bytes() for x in sd.iterdir()}
        self.assertEqual(len(set(before.values())),3)
        for f in sd.iterdir():self.assertEqual(f.stat().st_mode&0o777,0o444)
        self.cli('init');self.assertEqual(before,{x.name:x.read_bytes() for x in sd.iterdir()})
        self.assertFalse(self.calls())
        self.cli('install');self.assertIn(['pull','postgres:17.12-bookworm'],self.calls())
        self.log.unlink()
        self.cli('provision','--approve-fresh-k01')
        calls=self.calls();self.assertLess(next(i for i,a in enumerate(calls) if a[-1]=='preflight'),next(i for i,a in enumerate(calls) if 'up' in a))
        self.assertLess(next(i for i,a in enumerate(calls) if a[-1]=='k01-setup'),next(i for i,a in enumerate(calls) if a[-1]=='configure'))
        self.assertTrue(any('up' in a and '--no-recreate' in a and a[-1]=='k01-db' for a in calls))
        self.log.unlink()
        self.cli('provision','--approve-fresh-k01');self.assertFalse(any(a[-1] in {'k01-setup','configure'} for a in self.calls()))
        self.cli('status');self.cli('start');self.cli('research','verify');self.cli('stop')
        self.assertFalse(any('pull' in a and 'never' not in a or 'down' in a or '--volumes' in a or ('stop' in a and a[-1]!='k01-db') for a in self.calls()))
    def test_missing_active_volume_and_public_db_fail_closed(self):
        self.cli('init');self.cli('install');self.pre.write_text('active')
        r=self.cli('provision','--approve-fresh-k01',ok=False)
        self.assertIn(b'database_volume_missing',r.stderr)
        self.assertFalse(any('up' in a for a in self.calls()))
        self.vol.touch();self.state.touch();self.bad.touch()
        r=self.cli('start',ok=False);self.assertIn(b'database_image_or_ports',r.stderr)
        self.assertFalse(any('up' in a for a in self.calls()))
    def test_secret_permissions_and_pin_reject_tampering(self):
        self.cli('init');(self.root/'k01-secrets'/'app').chmod(0o644)
        self.cli('install',ok=False);self.assertEqual(self.calls(),[])
    def test_research_command_never_configures(self):
        self.cli('init');self.cli('install');self.vol.touch();self.state.touch()
        for cmd in ('preflight','configure'):
            self.cli('research',cmd,ok=False)
        self.assertFalse(any(a[-1] in {'preflight','configure'} for a in self.calls()))


if __name__=='__main__':unittest.main()
