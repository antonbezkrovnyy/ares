"""Installer argument guard tests only; never modify a host."""
import subprocess
from pathlib import Path
from unittest import TestCase
SCRIPT=Path(__file__).resolve().parents[1]/'install-ares-ubuntu.sh'
class InstallerTests(TestCase):
    def run_plan(self,*args,ok=True):
        p=subprocess.run(['bash',str(SCRIPT),'--release','v0.1.0-cisco-pilot.1','--source-commit','a'*40,'--approve-fresh-install','--approve-persistent-raw-buffer','--dry-run',*args],capture_output=True,text=True)
        self.assertEqual(p.returncode,0 if ok else 1,p.stdout+p.stderr); return p.stdout
    def test_syntax(self):
        subprocess.run(['bash','-n',str(SCRIPT)],check=True)
    def test_default_no_external_data(self):
        p=self.run_plan(); self.assertIn('listen=127.0.0.1',p);self.assertIn('no corpus or model dispatch',p);self.assertIn('No changes made',p)
    def test_live_provider_is_explicit_and_plan_matches_user_limits(self):
        plan=self.run_plan('--approve-live-neuraldeep','--vector-listen','192.0.2.1','--approve-public-vector-ingress')
        for x in ('live_neuraldeep=1','live_parallel=12','live_deadline=3600','live_timeout=900','live_model_calls=120','live_tool_calls=240'):
            self.assertIn(x,plan)
        self.run_plan('--approve-live-neuraldeep','--live-parallel','13',ok=False)
        self.run_plan('--approve-live-neuraldeep','--live-model-timeout','3600',ok=False)
        self.run_plan('--approve-live-neuraldeep','--live-model-calls','121',ok=False)
        full=self.run_plan('--approve-live-neuraldeep','--live-max-jobs','1763')
        self.assertIn('live_buffer_count=1763',full)
        self.assertIn('live_metadata_limit=9007199254740991',full)
        self.run_plan('--approve-live-neuraldeep','--live-buffer-count','2000','--live-metadata-limit','1000',ok=False)

    def test_pg_capacity_is_workload_derived_and_explicit(self):
        plan=self.run_plan('--approve-live-neuraldeep','--approve-postgres-control','--live-expected-eps','20')
        for field in ('postgres_control=1','live_expected_eps=20','live_max_jobs=72000','live_buffer_count=72000','live_horizon_tombstones=12000'):
            self.assertIn(field,plan)
        self.run_plan('--approve-postgres-control',ok=False)
        bounded=self.run_plan('--approve-live-neuraldeep','--approve-postgres-control','--approve-expired-provisional-retirement')
        self.assertIn('live_metadata_limit=42000',bounded);self.assertIn('postgres_expired_retirement=1',bounded)
        self.run_plan('--approve-live-neuraldeep','--live-expected-eps','0',ok=False)

    def test_exact_pins_and_directory(self):
        for x in (('--release','latest'),('--source-commit','deadbeef'),('--directory','/tmp/ares'),('--vector-port','65536')):
            self.run_plan(*x,ok=False)
    def test_private_link_required(self):
        self.run_plan('--vector-listen','10.1.2.3',ok=False)
        self.run_plan('--vector-listen','0.0.0.0','--trusted-private-link',ok=False)
        self.run_plan('--vector-listen','8.8.8.8','--trusted-private-link',ok=False)
        self.assertIn('listen=10.1.2.3',self.run_plan('--vector-listen','10.1.2.3','--trusted-private-link'))
    def test_public_listener_explicit(self):
        self.run_plan('--vector-listen','192.0.2.1',ok=False)
        self.assertIn('public_vector_ingress=1',self.run_plan('--vector-listen','192.0.2.1','--approve-public-vector-ingress'))
        for value in ('0.0.0.0','127.0.0.1','224.1.1.1','169.254.1.1'):
            self.run_plan('--vector-listen',value,'--approve-public-vector-ingress',ok=False)
        self.run_plan('--vector-listen','10.1.2.3','--trusted-private-link','--approve-public-vector-ingress',ok=False)
    def test_direct_https_explicit(self):
        self.run_plan('--web-public-ip','192.0.2.1','--web-bind-ip','10.1.2.3',ok=False)
        self.run_plan('--approve-direct-https',ok=False)
        self.assertIn('https=1',self.run_plan('--web-public-ip','192.0.2.1','--web-bind-ip','10.1.2.3','--approve-direct-https'))
    def test_approval_required(self):
        p=subprocess.run(['bash',str(SCRIPT),'--release','v0.1.0','--source-commit','a'*40,'--dry-run'],capture_output=True,text=True)
        self.assertEqual(p.returncode,1);self.assertIn('approvals required',p.stderr)

    def test_checkout_keeps_private_parent_but_readable_bind_files(self):
        import os, tempfile, stat
        line='(umask 022; git -C "$src" checkout --quiet --detach "$commit")'
        self.assertIn(line, SCRIPT.read_text())
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            origin=root/'origin';origin.mkdir()
            def git(repo,*args):
                return subprocess.check_output(['git','-C',str(repo),*args],stderr=subprocess.DEVNULL)
            git(origin,'init','-q')
            for name in ('temporal-stand-schema.sh','temporal-stand.yaml'):
                (origin/name).write_text('fixture\n')
            git(origin,'add','.')
            git(origin,'-c','user.name=fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture')
            private=root/'private';private.mkdir(mode=0o700)
            source=private/'source';source.mkdir(mode=0o700)
            git(source,'init','-q');git(source,'fetch','-q',str(origin),'HEAD')
            subprocess.run(['bash','-c','umask 077; '+line],env={**os.environ,'src':str(source),'commit':'FETCH_HEAD'},check=True)
            self.assertEqual(stat.S_IMODE(private.stat().st_mode),0o700)
            for name in ('temporal-stand-schema.sh','temporal-stand.yaml'):
                self.assertEqual(stat.S_IMODE((source/name).stat().st_mode),0o644)
            self.assertEqual(git(source,'status','--porcelain'),b'')

    def test_temporal_phase_verifies_existing_receipt_without_reinitialization(self):
        import os, tempfile
        body=SCRIPT.read_text().split('temporal_provision(){',1)[1].split('phase temporal-provision temporal_provision',1)[0]
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            env={**os.environ,'D':td}
            script='python3(){ printf "%s\\n" "$@"; }; temporal_provision(){'+body+'temporal_provision'
            def run():
                return subprocess.check_output(['bash','-ec',script],env=env,text=True).splitlines()
            self.assertEqual(run(),['scripts/stand-control.py','provision',td,'--approve-fresh-temporal'])
            receipt=root/'control-provisioned.json';receipt.write_text('{}')
            self.assertEqual(run(),['scripts/stand-control.py','verify-provision',td])
            receipt.unlink();receipt.symlink_to(root/'missing')
            self.assertEqual(run(),['scripts/stand-control.py','verify-provision',td])

    def test_monitoring_plan_explicit_retention_and_ports(self):
        opts=('--monitoring-port','8444','--monitoring-retention-days','7','--monitoring-retention-bytes','1073741824')
        self.run_plan(*opts,ok=False)
        plan=self.run_plan('--approve-monitoring',*opts)
        self.assertIn('monitoring=1',plan);self.assertIn('monitoring_retention_bytes=1073741824',plan)
        for port in ('443','5514','8443','8765','65536'):
            self.run_plan('--approve-monitoring','--monitoring-port',port,*opts[2:],ok=False)
        self.run_plan('--approve-monitoring',ok=False)
