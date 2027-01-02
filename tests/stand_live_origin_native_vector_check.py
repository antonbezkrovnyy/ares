"""Explicit local native Vector 0.64 + Rust + source provenance, synthetic-only."""
import hashlib,importlib.util,os,socket,subprocess,time,unittest
from pathlib import Path
from ares_core.contracts import canonical_json,content_digest
from ares_core.runtime_stand import RuntimeStand
from ares_core import runtime_live_origin as origin
from ares_core import stand_live_family as family
import test_stand_live_origin as fixture
import test_stand_live_family as family_fixture

def port():
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));return sock.getsockname()[1]

class NativeVectorProvenance(unittest.TestCase):
    def test_pinned_vector_tcp_udp_receipts_and_family(self):
        vector=Path(os.environ['ARES_TEST_VECTOR_BIN'])
        self.assertIn('0.64.0',subprocess.check_output([vector,'--version']).decode())
        f=fixture.LiveOriginTests('test_native_http_origin_duplicate_revocation_never_fixture_relabel')
        f.setUp();self.addCleanup(f.doCleanups)
        spec=importlib.util.spec_from_file_location('stand_pilot',Path(__file__).resolve().parents[1]/'scripts/stand-pilot.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        ip,sp=port(),port()
        c={'frame_bytes':4096,'vector_events':64,'batch_rows':2,'http_timeout_seconds':5,'retry_attempts':8}
        data=f.base/'vector-data';data.mkdir(mode=0o700)
        conf=m.render(c,v2=True).replace(b'/var/lib/vector',os.fsencode(data)).replace(b'0.0.0.0:5514',f'127.0.0.1:{sp}'.encode()).replace(b'http://ingress:5515',f'http://127.0.0.1:{ip}'.encode())
        path=f.base/'v2.toml';path.write_bytes(conf);path.chmod(0o600)
        digest=hashlib.sha256(conf).hexdigest();f.policy['collector_config_sha256']=digest;f.pd=content_digest(f.policy)
        f.path.write_bytes(canonical_json(f.policy));f.sha=hashlib.sha256(f.path.read_bytes()).hexdigest();f.approve()
        v=subprocess.run([vector,'validate','--deny-warnings','--no-environment',path],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=10)
        self.assertEqual(v.returncode,0,v.stdout.decode())
        samples=[b'{"family":"local-vector-test","message":"tcp synthetic"}',b'{"family":"local-vector-test","message":"udp synthetic"}']
        with fixture.receiver(f.root,f.pd,digest,port=ip):
            logfile=f.base/'vector.log'
            with open(logfile,'wb') as log:
                p=subprocess.Popen([vector,'--config',path,'--require-healthy','true'],stdout=log,stderr=log,
                      env={'PATH':os.defpath,'LANG':'C.UTF-8','LC_ALL':'C.UTF-8'})
                try:
                    deadline=time.monotonic()+15
                    while True:
                        if p.poll() is not None or time.monotonic()>deadline:raise AssertionError('local Vector startup failed')
                        try:
                            with socket.create_connection(('127.0.0.1',sp),timeout=.2) as tcp:tcp.sendall(samples[0]+b'\n')
                            break
                        except OSError:time.sleep(.1)
                    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:udp.sendto(samples[1],('127.0.0.1',sp))
                    deadline=time.monotonic()+15
                    while True:
                        with RuntimeStand.open(f.root) as s:
                            ids=[r[0] for r in s.flow.db.execute('SELECT id FROM obs').fetchall()]
                            if len(ids)==2:
                                r=[origin.read(s.flow,s.scope,s.source,i) for i in ids]
                                self.assertEqual({x['input_digest'] for x in r},{hashlib.sha256(x).hexdigest() for x in samples})
                                self.assertTrue(all(x['collector_config_sha256']==digest and x['classification']=='synthetic_live_test' for x in r))
                                break
                        if time.monotonic()>deadline:raise AssertionError('local Vector did not deliver both synthetic frames')
                        time.sleep(.1)
                finally:
                    if p.poll() is None:p.terminate()
                    try:p.wait(timeout=10)
                    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
        with RuntimeStand.open(f.root) as s:
            j=family.LiveFamilyJournal(s)
            doc={'format':family.POLICY,**{k:f.policy[k] for k in ('scope','source','operator_id','runtime_stream_id')},
                 'origin_policy_digest':f.pd,'expires_at_epoch':int(time.time())+500,'local_classification_authorized':True,
                 'classifier':family_fixture.CLASSIFIER,'max_decisions':4,'max_families':2,'protected_refs_authorized':False,
                 'max_refs_per_family':0,'max_total_refs':0,'sample_max_age_seconds':0}
            j.install(*family_fixture.wire(doc),authorize=True)
            out=j.tick(limit=4)
            self.assertEqual((out['family_count'],out['counts']['classified'],out['stored_refs']),(1,2,0),out)
if __name__=='__main__':unittest.main()
