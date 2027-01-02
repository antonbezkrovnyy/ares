#!/usr/bin/env python3
"""Actual Docker monitoring acceptance on isolated GitHub-hosted CI; no provider."""
import argparse,importlib.util,json,os,secrets,socket,subprocess,sys,tempfile,time
from pathlib import Path
from urllib.parse import urlencode
from uuid import uuid4

REPO=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('monitor',REPO/'scripts/stand-monitoring.py');M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)
MARKER=b'PRIVATE_SYNTHETIC_MONITORING'
def run(*a,capture=False,check=True,input_bytes=None):
    p=subprocess.run(a,cwd=REPO,stdout=subprocess.PIPE if capture else None,stderr=None,check=check,timeout=1800,input=input_bytes)
    return p.stdout
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def query(directory,c,password,expr,at=None):
    args={'query':expr}
    if at is not None:args['time']=str(at)
    code,data=M.api(directory,c,'/api/datasources/proxy/uid/ares-prom/api/v1/query?'+urlencode(args),password)
    assert code==200 and MARKER not in data and password not in data
    v=json.loads(data);assert v['status']=='success'
    return v['data']['result']
def wait_metric(directory,c,password,expr,value,timeout=120):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        rows=query(directory,c,password,expr)
        if len(rows)==1 and float(rows[0]['value'][1])==value:return rows[0]['value'][0]
        time.sleep(2)
    raise RuntimeError('monitoring.expected_metric_not_observed')
def fixture(project):
    # Synthetic test-only durable queue metadata and actual offline F04 gateway.
    # This proves the scrape/query pipeline, NOT that live candidates were learned.
    code="""from uuid import uuid4
from ares_core.runtime_stand import RuntimeStand
from ares_core.stand_live_parser_queue import SCHEMA
from ares_core.contracts import canonical_json,content_digest
from test_gateway import Harness
with RuntimeStand.open('/var/lib/ares') as s:
    h=Harness(s.store,scope=s.scope,principal=s.operator_id)
    admission,request=h.request();h.gw.invoke(request,admission_id=admission['admission_id'])
    identity={'scope':s.scope,'source':s.source,'operator_id':s.operator_id,'runtime_stream_id':s.flow.research_stream_id}
    key=(s.session.scope_key,s.flow.research_stream_id,s.source,s.operator_id)
    p={**identity,'expires_at_epoch':2000000000,'max_jobs':10,'max_parallel_jobs':2}
    counts={'expired_skipped':0,'enqueued':1,'capacity_blocked':0}
    oid=str(uuid4());j={**identity,'observation_id':oid,'attempt':1,'state':'queued','first_seq':1,'expires_at_epoch':2000000000,'reason':None}
    with s.session.atomic() as db:
        for stmt in SCHEMA:db.execute(stmt)
        db.execute('INSERT INTO stand_live_parser_queue VALUES(?,?,?,?,?,?,?,?,?,?)',(*key,canonical_json(p),content_digest(p),'synthetic-test-only',1,0,canonical_json(counts)))
        db.execute('INSERT INTO stand_live_parser_job VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(*key,oid,1,1,'queued',1,2000000000,canonical_json(j),content_digest(j)))
"""
    M.docker('run','--rm','--network','none','--user','65532:65532','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--env','PYTHONPATH=/opt/ares/tests','--mount',f'type=volume,src={project}_runtime-state,dst=/var/lib/ares','--entrypoint','python',project+'-operator','-c',code,timeout=120)
def negative_scrape(directory,c,pins):
    code="""import http.client
from pathlib import Path
def get(path,headers=None):
 c=http.client.HTTPConnection('metrics',9464,timeout=5);c.request('GET',path,headers=headers or {});r=c.getresponse();value=r.status;r.read();c.close();return value
assert get('/metrics')==401
assert get('/metrics',{'Authorization':'Bearer '+'0'*64})==401
"""
    # Exec real exporter container, no Docker socket/cross-network exposure.
    cid=M.service_ids(directory,c,pins)['metrics']
    M.docker('exec',cid,'python','-c',code)
def main():
    parser=argparse.ArgumentParser(allow_abbrev=False);parser.add_argument('--https',action='store_true');a=parser.parse_args()
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ENVIRONMENT')=='github-hosted' and os.geteuid()==0
    with tempfile.TemporaryDirectory(prefix='ares-monitoring-ci-') as td:
        root=Path(td)/'stand';listen_port=port();grafana_port=port()
        def stand(action,*args,**kw):return run('sh','scripts/stand.sh',action,str(root),*args,**kw)
        def pilot(action,*args,**kw):return run(sys.executable,'scripts/stand-pilot.py',action,str(root),*args,**kw)
        def mon(action,*args,**kw):return run(sys.executable,'scripts/stand-monitoring.py',action,str(root),*args,**kw)
        installed=pilot_started=monitor_started=False
        try:
            stand('init');pilot('configure','--source','synthetic.audit','--listen','127.0.0.1','--port',str(listen_port),'--batch-rows','8','--frame-bytes','4096','--vector-events','64','--idle-seconds','10','--http-timeout-seconds','300','--retry-attempts','20','--approve-local-processing')
            pilot('install');installed=True;stand('start');stand('operator','init','--demo-policy','--source','synthetic.audit');stand('sample-prepare')
            files='/var/lib/ares/synthetic-sample';bundle=json.loads(stand('operator','admit-native','--rules',files+'/rules-kv.json','--examples',files+'/controls-kv.json',capture=True))['bundle_id']
            stand('operator','activate-native','--bundle-id',bundle,'--expected-bundle-id','none','--operation-id',str(uuid4()))
            project=M.project(root);fixture(project)
            pilot('start');pilot_started=True
            with socket.create_connection(('127.0.0.1',listen_port),timeout=10) as sock:
                sock.sendall(b'2026-03-10T13:15:00+03:00 user='+MARKER+b' op=read object=doc-12 bytes=2048\nunknown '+MARKER+b'\n')
            password=secrets.token_hex(16).encode()
            extra=[]
            if a.https:
                crt=Path(td)/'tls.crt';key=Path(td)/'tls.key'
                run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1','-keyout',str(key),'-out',str(crt))
                crt.chmod(0o600);key.chmod(0o600);extra=['--approve-direct-https','--tls-cert',str(crt),'--tls-key',str(key)]
            mon('init','--port',str(grafana_port),'--retention-days','1','--retention-bytes','268435456','--password-stdin',*extra,input_bytes=password+b'\n')
            mon('install');monitor_started=True;mon('start')
            directory=root/'monitoring';c=M.doc(directory/'config.json');pins=M.verified_images(directory,project)
            negative_scrape(directory,c,pins)
            wait_metric(directory,c,password,'ares_ops_runtime_accepted_observations',2)
            wait_metric(directory,c,password,'ares_ops_runtime_outcomes{state="unknown_format"}',1)
            wait_metric(directory,c,password,'ares_ops_feedback_occurrences{state="awaiting_plan"}',1)
            before=wait_metric(directory,c,password,'ares_ops_live_jobs{state="queued"}',1)
            wait_metric(directory,c,password,'ares_ops_model_calls_by_state{state="settled"}',1)
            wait_metric(directory,c,password,'ares_ops_parser_preview_available',0)  # No reviewed overlay in this fixture.
            mon('stop');mon('start');mon('status')
            rows=query(directory,c,password,'ares_ops_live_jobs{state="queued"}',before);assert len(rows)==1 and rows[0]['value'][1]=='1'
            print('Actual Prometheus scrape, Grafana authenticated datasource/query/dashboard, synthetic queue, actual Vector/Rust F07/K06 and offline F04, persistence and private port checks passed.')
        finally:
            if monitor_started:mon('stop',check=False)
            if pilot_started:pilot('stop',check=False)
            if installed:stand('stop',check=False)
if __name__=='__main__':main()
