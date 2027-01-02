"""Fresh PG profile construction guards; no Docker or external request."""
import json,os,stat,subprocess,sys,tempfile,unittest
from pathlib import Path
SCRIPTS=Path(__file__).resolve().parents[1]
PG=SCRIPTS/'stand-pg-control.py'
PILOT=SCRIPTS/'stand-pilot.py'
class PGLauncherTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        f=self.root/'stand.env';f.write_text('ARES_STAND_PROJECT=ares-stand-'+'a'*16+'\nARES_STAND_NATS_PASSWORD='+'b'*48+'\n');f.chmod(0o600)
        kd=self.root/'k01-secrets';kd.mkdir(mode=0o700)
        for i,name in enumerate(('admin','migrate','app')):
            f=kd/name;f.write_text(str(i+1)*64+'\n');f.chmod(0o444)
        self.args=['init',str(self.root),'--max-jobs','36000','--parallel','12','--expires-at-epoch','9007199254740','--deadline','3600','--timeout','900','--model-calls','120','--tool-calls','240','--approve-fresh-postgres-control']
    def command(self,path,args):
        return subprocess.run([sys.executable,str(path),*args],capture_output=True,text=True)
    def test_explicit_stable_plan_restricted_secret_files_no_external_effect(self):
        self.assertEqual(self.command(PG,self.args).returncode,0)
        plan=self.root/'pg-control-config.json';first=plan.read_bytes();self.assertEqual(stat.S_IMODE(plan.stat().st_mode),0o600)
        self.assertEqual(self.command(PG,self.args).returncode,0);self.assertEqual(plan.read_bytes(),first)
        override=json.loads((self.root/'pg-live-worker.yaml').read_bytes())
        self.assertEqual(override['services']['pg-live-parser']['command'][:3],['run','--approve-live-neuraldeep','--approve-provisional-publication'])
        sd=self.root/'pg-control-secrets';self.assertEqual(stat.S_IMODE(sd.stat().st_mode),0o700)
        vals=[]
        for name in ('admin','migrate','app','observer'):
            p=sd/name;self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o444);vals.append(p.read_bytes())
        self.assertEqual(len(set(vals)),4)
        bad=self.args.copy();bad[bad.index('36000')]='12'
        self.assertNotEqual(self.command(PG,bad).returncode,0)
        self.assertEqual(plan.read_bytes(),first)
    def test_legacy_start_refused_after_pg_intent_before_docker(self):
        self.assertEqual(self.command(PG,self.args).returncode,0)
        for action in ('start','status','provision-live-learning'):
            if action=='provision-live-learning':continue
            r=self.command(PILOT,[action,str(self.root),'--control-profile','--delivery-v2','--disk-buffer'])
            self.assertNotEqual(r.returncode,0);self.assertIn('postgres_authority_requires_explicit_profile',r.stderr)
    def test_missing_pg_approval_rejected(self):
        r=self.command(PG,self.args[:-1]);self.assertNotEqual(r.returncode,0)
        self.assertFalse((self.root/'pg-control-config.json').exists())
if __name__=='__main__':unittest.main()
