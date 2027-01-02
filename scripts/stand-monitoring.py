#!/usr/bin/env python3
"""Explicit rootful private monitoring launcher; never modifies pilot services."""
import argparse,base64,getpass,hashlib,http.client,ipaddress,json,os,re,secrets,socket,ssl,stat,subprocess,sys,time
from pathlib import Path
from urllib.parse import urlencode

REPO=Path(__file__).resolve().parents[1]
IMAGES={'prometheus':'prom/prometheus:v3.13.7','grafana':'grafana/grafana:13.4.1-ubuntu'}
SERVICES=('metrics','prometheus','grafana')
FAILURE_CODES=frozenset(('services_not_running','private_network','ui_network','network_membership','container_image','container_ports','container_published_ports','container_network','docker_socket_forbidden','runtime_mount','container_state','container_identity','container_user','grafana_health','grafana_anonymous','grafana_dashboard','grafana_datasource','prometheus_query','prometheus_scrape','api_response','command_failed'))
ID=re.compile(r'sha256:[a-f0-9]{64}')
PROJECT=re.compile(r'ares-stand-[a-f0-9]{16}')
class MonitorError(ValueError):
    def __init__(self,reason):
        self.reason=reason
        super().__init__('monitor.'+reason)
def need(ok,reason):
    if not ok:raise MonitorError(reason)
def private_dir(path):
    s=path.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077,'private_directory')
def read(path,uid=0,max_bytes=65536):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==uid and not st.st_mode&0o077 and st.st_size<=max_bytes,'private_file')
        b=f.read(max_bytes+1);need(len(b)<=max_bytes,'private_file');return b
def write(path,b,uid=0):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(b);f.flush();os.fchmod(f.fileno(),0o600);os.fchown(f.fileno(),uid,uid);os.fsync(f.fileno())
def write_json(path,value):
    write(path,(json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode())
def doc(path):
    return json.loads(read(path))
def project(root):
    need(os.geteuid()==0 and root.is_absolute(),'rootful_private_installation');private_dir(root)
    m=re.fullmatch(rb'ARES_STAND_PROJECT=(ares-stand-[a-f0-9]{16})\nARES_STAND_NATS_PASSWORD=[a-f0-9]{48}\n',read(root/'stand.env'))
    need(m is not None,'stand_identity');return m[1].decode()
def execute(*args,env=None,timeout=60):
    allow={'PATH','HOME','USER','LOGNAME','LANG','LC_ALL','DOCKER_CONFIG','XDG_RUNTIME_DIR'}
    e={k:v for k,v in os.environ.items() if k in allow}
    if env:e.update(env)
    p=subprocess.run(args,cwd=REPO,env=e,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
    need(p.returncode==0 and len(p.stdout)<=4*1024*1024,'command_failed');return p.stdout
def docker(*args,**kw):return execute('docker','--host','unix:///var/run/docker.sock',*args,**kw)
def verify_engine():
    need(docker('info','--format','{{.OSType}}').strip()==b'linux','engine')
    options=json.loads(docker('info','--format','{{json .SecurityOptions}}'))
    need(type(options) is list and all(type(x) is str and 'rootless' not in x and 'userns' not in x for x in options),'engine')
    version=docker('version','--format','{{.Server.Version}}').decode().strip()
    m=re.match(r'(\d+)\.',version);need(m is not None and int(m[1])>=28,'engine_28_required')
def ipv4(text):
    x=ipaddress.IPv4Address(text);need(not(x.is_unspecified or x.is_multicast or x.is_link_local),'address');return str(x)
def assigned(ip):
    result=json.loads(execute('ip','-j','address','show'))
    return any(a.get('family')=='inet' and a.get('local')==ip for i in result for a in i.get('addr_info',[]))
def validate_config(c,proj):
    need(type(c) is dict and set(c)=={'format','project','port','listen','access_ip','protocol','retention_days','retention_bytes'} and c['format']=='ares.monitoring/1' and c['project']==proj,'config')
    need(type(c['port']) is int and 1024<=c['port']<=65535 and type(c['retention_days']) is int and c['retention_days']>0 and type(c['retention_bytes']) is int and c['retention_bytes']>0,'capacity')
    need(c['listen']==ipv4(c['listen']) and c['access_ip']==ipv4(c['access_ip']),'address')
    need(c['protocol']=='https' or (c['protocol']=='http' and c['listen']==c['access_ip']=='127.0.0.1'),'public_plaintext_forbidden')
    return c
def password_bytes(b):
    need(type(b) is bytes and re.fullmatch(rb'[!-~]{16,128}\n?',b) is not None,'password_shape');return b.rstrip(b'\n')
def cert_context(directory):
    ctx=ssl.create_default_context()
    ctx.load_verify_locations(cafile=str(directory/'tls.crt'))
    return ctx
def init(root,proj,a):
    directory=root/'monitoring';need(not directory.exists() and not directory.is_symlink(),'fresh_monitoring_required')
    listen=ipv4(a.listen);access=ipv4(a.access_ip or listen);https=a.approve_direct_https
    need((https and a.tls_cert is not None and a.tls_key is not None) or (not https and a.tls_cert is None and a.tls_key is None and listen==access=='127.0.0.1'),'direct_https_required')
    need(assigned(listen),'listen_address_unassigned')
    c=validate_config({'format':'ares.monitoring/1','project':proj,'port':a.port,'listen':listen,'access_ip':access,'protocol':'https' if https else 'http','retention_days':a.retention_days,'retention_bytes':a.retention_bytes},proj)
    password=password_bytes(sys.stdin.buffer.read(130) if a.password_stdin else getpass.getpass('Grafana password (16+ printable ASCII characters): ').encode('ascii'))
    if https:
        # Owner-provided private key, never follow symbolic links or publish it.
        crt=read(a.tls_cert,max_bytes=1<<20);key=read(a.tls_key,max_bytes=1<<20)
        check=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);check.load_cert_chain(str(a.tls_cert),str(a.tls_key),password='')
    directory.mkdir(mode=0o700);token=secrets.token_hex(32).encode()+b'\n'
    write(directory/'exporter-token',token,65532);write(directory/'prometheus-token',token,65534);write(directory/'grafana-password',password,472)
    if https:
        write(directory/'tls.crt',crt,472);write(directory/'tls.key',key,472)
    write_json(directory/'config.json',c)
    print('Monitoring identity created; Grafana username ares. No services started.')
def image_id(ref):
    s=docker('image','inspect',ref,'--format','{{.Id}}').decode().strip();need(ID.fullmatch(s) is not None,'image_id');return s
def pin_image(service):
    tag=IMAGES[service];docker('pull',tag,timeout=900)
    refs=json.loads(docker('image','inspect',tag,'--format','{{json .RepoDigests}}'))
    repo=tag.rpartition(':')[0];matches=[v for v in refs if type(v) is str and re.fullmatch(r'(?:docker.io/)?'+re.escape(repo)+r'@sha256:[a-f0-9]{64}',v)]
    need(len(matches)==1,'official_image_digest');return {'ref':matches[0],'id':image_id(matches[0])}
def install_images(directory,proj):
    receipt=directory/'images.json'
    if not receipt.exists():write_json(receipt,{'operator':{'ref':proj+'-operator','id':image_id(proj+'-operator')},**{k:pin_image(k) for k in IMAGES}})
    else:
        pins=verified_images(directory,proj,verify_local=False)
        for k in IMAGES:docker('pull',pins[k]['ref'],timeout=900)
    return verified_images(directory,proj)
def verified_images(directory,proj,verify_local=True):
    p=doc(directory/'images.json');need(type(p) is dict and set(p)=={'operator',*IMAGES},'image_receipt')
    for k,v in p.items():
        need(type(v) is dict and set(v)=={'ref','id'} and ID.fullmatch(v['id']) is not None,'image_receipt')
        if k=='operator':need(v['ref']==proj+'-operator','operator_image')
        else:
            repo=IMAGES[k].rpartition(':')[0];need(re.fullmatch(r'(?:docker.io/)?'+re.escape(repo)+r'@sha256:[a-f0-9]{64}',v['ref']) is not None,'image_receipt')
        if verify_local:need(image_id(v['ref'])==v['id'],'image_changed')
    return p
def verify_volume(proj):
    for k,v in [('com.docker.compose.project',proj),('com.docker.compose.volume','runtime-state')]:
        need(docker('volume','inspect',proj+'_runtime-state','--format','{{ index .Labels "'+k+'" }}').decode().strip()==v,'runtime_volume')
def credentials(directory,c):
    token=read(directory/'exporter-token',65532,65);need(re.fullmatch(rb'[0-9a-f]{64}\n',token) is not None and read(directory/'prometheus-token',65534,65)==token,'scrape_token')
    password=password_bytes(read(directory/'grafana-password',472,128))
    if c['protocol']=='https':read(directory/'tls.crt',472,1<<20);read(directory/'tls.key',472,1<<20)
    return password
def asset_receipt(c):
    names=['compose.stand-monitoring.yaml','monitoring/prometheus.yml','monitoring/grafana/datasource.yml','monitoring/grafana/dashboards.yml','monitoring/grafana/ares-operations.json']
    if c['protocol']=='https':names.append('compose.stand-monitoring-https.yaml')
    return {'assets':{name:hashlib.sha256((REPO/name).read_bytes()).hexdigest() for name in names},'plan':c}
def assert_assets(directory,c):
    need(doc(directory/'validated-config.json')==asset_receipt(c),'validated_config_changed')
def compose(directory,c,pins,*args,timeout=180):
    project=c['project'];url=f"{c['protocol']}://{c['access_ip']}:{c['port']}/"
    env={'ARES_MON_OPERATOR':pins['operator']['ref'],'ARES_MON_PROM_IMAGE':pins['prometheus']['ref'],'ARES_MON_GRAFANA_IMAGE':pins['grafana']['ref'],'ARES_MON_SECRETS':str(directory),'ARES_MON_RUNTIME_VOLUME':project+'_runtime-state','ARES_MON_RETENTION_DAYS':str(c['retention_days']),'ARES_MON_RETENTION_BYTES':str(c['retention_bytes']),'ARES_MON_GRAFANA_PORT':str(c['port']),'ARES_MON_GRAFANA_LISTEN':c['listen'],'ARES_MON_GRAFANA_ROOT_URL':url,'ARES_MON_GRAFANA_PROTOCOL':c['protocol'],'ARES_MON_COOKIE_SECURE':'true' if c['protocol']=='https' else 'false'}
    files=['-f',str(REPO/'compose.stand-monitoring.yaml')]
    if c['protocol']=='https':files+=['-f',str(REPO/'compose.stand-monitoring-https.yaml')]
    return docker('compose','--project-name',project+'-monitoring',*files,*args,env=env,timeout=timeout)
def service_ids(directory,c,pins):
    out={}
    for service in SERVICES:
        rows=compose(directory,c,pins,'ps','-a','-q',service).decode().splitlines();need(len(rows)<=1 and all(re.fullmatch(r'[a-f0-9]{64}',x) for x in rows),'container_identity')
        out[service]=rows[0] if rows else None
    return out
def container_state(cid,service,c,pins):
    if cid is None:return {'state':'absent','running':False}
    data=json.loads(docker('inspect','--format','{"status":{{json .State.Status}},"running":{{json .State.Running}},"restarting":{{json .State.Restarting}},"restarts":{{.RestartCount}},"exit":{{.State.ExitCode}},"image":{{json .Image}},"ports":{{json .HostConfig.PortBindings}},"actual_ports":{{json .NetworkSettings.Ports}},"user":{{json .Config.User}},"mounts":{{json .Mounts}},"networks":{{json .NetworkSettings.Networks}}}',cid))
    wanted=pins['operator' if service=='metrics' else service]['id'];need(data['image']==wanted,'container_image')
    expected={'3000/tcp':[{'HostIp':c['listen'],'HostPort':str(c['port'])}]} if service=='grafana' else {}
    need((data['ports'] or {})==expected,'container_ports')
    # Docker can accept HostConfig.PortBindings but omit the actual NAT on
    # an internal-only network. An exposing image can also report null
    # port entries; these are not published ports.
    actual=data['actual_ports'] or {}
    need(type(actual) is dict,'container_published_ports')
    published={port:bindings for port,bindings in actual.items() if bindings is not None}
    running=data['status']=='running' and data['running'] and not data['restarting']
    need((published==expected if running else published in ({},expected)),'container_published_ports')
    networks={c['project']+'-monitoring_metrics-internal'}
    if service=='grafana':networks.add(c['project']+'-monitoring_grafana-ui')
    need(set(data['networks'])==networks,'container_network')
    need(data['user']=={'metrics':'65532:65532','prometheus':'65534:65534','grafana':'472:472'}[service],'container_user')
    mounts=data['mounts'];need(all(m.get('Destination')!='/var/run/docker.sock' and not str(m.get('Source','')).endswith('/docker.sock') for m in mounts),'docker_socket_forbidden')
    if service=='metrics':
        rows=[m for m in mounts if m.get('Destination')=='/var/lib/ares'];need(len(rows)==1 and rows[0].get('Name')==c['project']+'_runtime-state' and rows[0].get('RW') is False,'runtime_mount')
    need(data['status'] in ('created','restarting','running','removing','paused','exited','dead') and type(data['running']) is bool and type(data['restarting']) is bool and type(data['restarts']) is int and type(data['exit']) is int,'container_state')
    return {'state':data['status'],'running':running,'restart_count':data['restarts'],'exit_code':data['exit']}
def verify_networks(c,ids):
    prefix=c['project']+'-monitoring_'
    for name,internal,members,reason in (
            ('metrics-internal',True,set(ids.values()),'private_network'),
            ('grafana-ui',False,{ids['grafana']},'ui_network')):
        value=json.loads(docker('network','inspect',prefix+name,'--format','{"internal":{{json .Internal}},"driver":{{json .Driver}},"containers":{{json .Containers}}}'))
        need(value['internal'] is internal and value['driver']=='bridge',reason)
        need(type(value['containers']) is dict and set(value['containers'])==members,'network_membership')

def verification_reason(exc):
    # Closed metadata only, never raw exception text, URLs, response or secrets.
    if isinstance(exc,MonitorError):return exc.reason if exc.reason in FAILURE_CODES else 'verification_failed'
    if isinstance(exc,ssl.SSLError):return 'grafana_tls_failed'
    if isinstance(exc,ConnectionRefusedError):return 'grafana_connect_refused'
    if isinstance(exc,TimeoutError):return 'grafana_connect_timeout'
    if isinstance(exc,http.client.HTTPException):return 'grafana_http_protocol'
    if isinstance(exc,OSError):return 'grafana_connection_failed'
    return 'grafana_api_contract'

class LocalTLS(http.client.HTTPSConnection):
    def __init__(self,address,host,port,context):
        self.address=address;super().__init__(host,port,context=context,timeout=5)
    def connect(self):
        raw=socket.create_connection((self.address,self.port),timeout=5);self.sock=self._context.wrap_socket(raw,server_hostname=self.host)
def api(directory,c,path,password=None):
    if c['protocol']=='https':conn=LocalTLS(c['listen'],c['access_ip'],c['port'],cert_context(directory))
    else:conn=http.client.HTTPConnection(c['listen'],c['port'],timeout=5)
    try:
        headers={'Host':f"{c['access_ip']}:{c['port']}"}
        if password is not None:headers['Authorization']='Basic '+base64.b64encode(b'ares:'+password).decode('ascii')
        conn.request('GET',path,headers=headers);res=conn.getresponse();data=res.read((2<<20)+1);need(len(data)<=2<<20,'api_response');return res.status,data
    finally:conn.close()
def verify_api(directory,c,password):
    code,data=api(directory,c,'/api/health');need(code==200 and json.loads(data).get('database')=='ok','grafana_health')
    code,_=api(directory,c,'/api/dashboards/uid/ares-operations');need(code in (401,403),'grafana_anonymous')
    code,data=api(directory,c,'/api/dashboards/uid/ares-operations',password);need(code==200 and json.loads(data)['dashboard']['uid']=='ares-operations','grafana_dashboard')
    code,data=api(directory,c,'/api/datasources/uid/ares-prom',password);need(code==200 and json.loads(data).get('url')=='http://prometheus:9090','grafana_datasource')
    code,data=api(directory,c,'/api/datasources/proxy/uid/ares-prom/api/v1/query?'+urlencode({'query':'up{job="ares"}'}),password)
    need(code==200,'prometheus_query');value=json.loads(data);rows=value.get('data',{}).get('result',[]);need(value.get('status')=='success' and len(rows)==1 and rows[0]['value'][1]=='1','prometheus_scrape')
    return {'grafana_database':'ok','dashboard_provisioned':True,'prometheus_scrape_up':True}
def status(directory,c,pins,password,wait=False):
    deadline=time.monotonic()+(180 if wait else 0)
    while True:
        states={}
        try:
            ids=service_ids(directory,c,pins)
            for k,cid in ids.items():states[k]=container_state(cid,k,c,pins)
            need(all(v['running'] for v in states.values()),'services_not_running')
            verify_networks(c,ids)
            verified=verify_api(directory,c,password);return {'services':states,**verified,'grafana_url':f"{c['protocol']}://{c['access_ip']}:{c['port']}/d/ares-operations"},True
        except (MonitorError,OSError,ValueError,TypeError,KeyError,http.client.HTTPException) as exc:
            if time.monotonic()>=deadline:return {'services':states,'grafana_database':'unavailable','dashboard_provisioned':False,'prometheus_scrape_up':False,'failure_reason':verification_reason(exc)},False
            time.sleep(2)
def main(argv=None):
    cli=argparse.ArgumentParser(allow_abbrev=False);sub=cli.add_subparsers(dest='action',required=True)
    for name in ('init','install','start','status','stop'):
        q=sub.add_parser(name);q.add_argument('root',type=Path)
        if name=='init':
            q.add_argument('--port',type=int,required=True);q.add_argument('--retention-days',type=int,required=True);q.add_argument('--retention-bytes',type=int,required=True);q.add_argument('--listen',default='127.0.0.1');q.add_argument('--access-ip');q.add_argument('--approve-direct-https',action='store_true');q.add_argument('--tls-cert',type=Path);q.add_argument('--tls-key',type=Path);q.add_argument('--password-stdin',action='store_true')
    a=cli.parse_args(argv)
    try:
        proj=project(a.root);verify_engine()
        if a.action=='init':init(a.root,proj,a);return 0
        directory=a.root/'monitoring';private_dir(directory);c=validate_config(doc(directory/'config.json'),proj);password=credentials(directory,c);verify_volume(proj)
        if a.action=='install':
            if (directory/'validated-config.json').exists():assert_assets(directory,c)
            pins=install_images(directory,proj);compose(directory,c,pins,'run','--rm','--no-deps','--pull','never','-T','--entrypoint','/bin/promtool','prometheus','check','config','/etc/prometheus/ares.yml')
            if not (directory/'validated-config.json').exists():write_json(directory/'validated-config.json',asset_receipt(c))
            assert_assets(directory,c)
            print('Pinned monitoring images and exact Prometheus configuration verified.');return 0
        assert_assets(directory,c);pins=verified_images(directory,proj)
        if a.action=='start':
            need(assigned(c['listen']),'listen_address_unassigned')
            # Existing container mismatches fail before attempted start. Never recreate.
            for k,cid in service_ids(directory,c,pins).items():
                if cid:container_state(cid,k,c,pins)
            compose(directory,c,pins,'up','--detach','--no-build','--pull','never','--no-recreate',*SERVICES)
        if a.action=='stop':
            compose(directory,c,pins,'stop',*SERVICES);print('Monitoring stopped; both data volumes retained, ARES unchanged.');return 0
        out,ready=status(directory,c,pins,password,wait=a.action=='start');print(json.dumps(out,sort_keys=True));return 0 if ready else 1
    except (MonitorError,OSError,ValueError,KeyError,TypeError,AttributeError,subprocess.SubprocessError,http.client.HTTPException) as exc:
        print('monitor.failed_closed:'+verification_reason(exc),file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
