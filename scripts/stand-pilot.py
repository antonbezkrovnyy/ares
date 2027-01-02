#!/usr/bin/env python3
"""Owner-operated Vector + ARES persistent pilot; no implicit approval/activation."""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import stat
import subprocess
import sys
import time
from uuid import uuid4
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TAG = 'timberio/vector:0.64.0-debian'
DIGEST = re.compile(r'timberio/vector@sha256:[a-f0-9]{64}\Z')
IMAGE_ID = re.compile(r'sha256:[a-f0-9]{64}\Z')
SERVICES = ('nats', 'snapshot-anchor', 'dashboard', 'ingress', 'worker', 'vector')
LIVE_ACTIONS={'live-origin-info','approve-live-origin','revoke-live-origin','approve-live-family','live-family-status','live-family-tick','revoke-live-family'}
SERVICE_ACTIONS={'provision-live-embedding','provision-live-learning','start-live-learning','live-learning-status','stop-live-learning'}
SEARCH_ACTIONS={'provision-live-search','start-live-search','live-search-status','stop-live-search','revoke-live-search','smoke-live-search'}
SEARCH_IMAGE='searxng/searxng@sha256:5ed0323b5f5f8701264ef65e239a2bd83cb57098f2b971fa30bf79c06eeae271'
SEARCH_MARKER='pilot-live-search.json'
SEARCH_CONFIG='searxng-config'
SEARCH_CATALOG='ares.parser.searxng.catalog/1'
SEARCH_FIELDS={'max_queries','max_results','timeout_seconds','max_response_bytes','max_result_chars','topics'}
SHA256=re.compile(r'[a-f0-9]{64}\Z')
UUID=re.compile(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\Z')
PRIVATE_NETS = tuple(ipaddress.ip_network(x) for x in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
NUMERIC = {'FRAME_BYTES': 'frame_bytes', 'VECTOR_EVENTS': 'vector_events',
           'BATCH_ROWS': 'batch_rows', 'HTTP_TIMEOUT_SECONDS': 'http_timeout_seconds',
           'RETRY_ATTEMPTS': 'retry_attempts'}


class PilotError(ValueError):
    """Closed operator diagnostic; never print config, command stderr or secrets."""


def need(ok, reason):
    if not ok:
        raise PilotError(reason)


def private_dir(path):
    s = path.lstat()
    need(stat.S_ISDIR(s.st_mode) and not path.is_symlink() and s.st_uid == os.getuid()
         and not s.st_mode & 0o077, 'pilot.private_installation')


def read_file(path, *, private=True, maxbytes=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == os.getuid()
             and not s.st_mode & (0o077 if private else 0o022)
             and s.st_size <= maxbytes, 'pilot.private_file')
        data = f.read(maxbytes + 1)
        need(len(data) <= maxbytes, 'pilot.file_bound')
        return data


def write_once(path, data, *, mode=0o600):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    except FileExistsError:
        need(read_file(path, private=mode == 0o600) == data, 'pilot.configuration_changed')
        return
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())


def strict_json(raw):
    def pairs(xs):
        d = {}
        for k, v in xs:
            need(k not in d, 'pilot.duplicate_key')
            d[k] = v
        return d
    return json.loads(raw, object_pairs_hook=pairs)


def json_bytes(d):
    return (json.dumps(d, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')


def installation(path):
    need(path.is_absolute() and '\n' not in str(path), 'pilot.absolute_installation')
    private_dir(path)
    m = re.fullmatch(rb'ARES_STAND_PROJECT=(ares-stand-[a-f0-9]{16})\nARES_STAND_NATS_PASSWORD=([a-f0-9]{48})\n',
                     read_file(path / 'stand.env'))
    need(m is not None, 'pilot.stand_environment')
    return tuple(x.decode('ascii') for x in m.groups())


def validated(c):
    keys = {'source', 'listen', 'port', 'trusted_private_link', 'batch_rows', 'frame_bytes',
            'vector_events', 'idle_seconds', 'http_timeout_seconds', 'retry_attempts',
            'local_processing_authorized'}
    need(type(c) is dict and set(c) in (keys, keys | {'public_vector_ingress'}), 'pilot.configuration')
    need(type(c['source']) is str and re.fullmatch(r'[a-z][a-z0-9_.-]{0,95}', c['source']),
         'pilot.source')
    need(type(c['listen']) is str, 'pilot.listen')
    addr = ipaddress.IPv4Address(c['listen'])
    need(str(addr) == c['listen'], 'pilot.listen')
    if 'public_vector_ingress' in c:
        need(c['public_vector_ingress'] is True and c['trusted_private_link'] is False
             and not (addr.is_unspecified or addr.is_loopback or addr.is_multicast
                      or addr.is_link_local or addr.is_reserved), 'pilot.public_bind_policy')
    else:
        need(type(c['trusted_private_link']) is bool and (
            addr == ipaddress.IPv4Address('127.0.0.1') or
            (c['trusted_private_link'] and any(addr in n for n in PRIVATE_NETS))
        ), 'pilot.private_bind_only')
    # No silent production capacity choices. Policy is caller-provided.
    for k in ('port', 'batch_rows', 'frame_bytes', 'vector_events', 'idle_seconds',
              'http_timeout_seconds', 'retry_attempts'):
        need(type(c[k]) is int and c[k] > 0, 'pilot.numeric_policy')
    need(1024 <= c['port'] <= 65535 and c['port'] != 8765 and c['frame_bytes'] <= 65535
         and c['http_timeout_seconds'] >= c['idle_seconds'] + 30 * c['batch_rows']
         and c['vector_events'] >= c['batch_rows'], 'pilot.transport_policy')
    need(c['local_processing_authorized'] is True, 'pilot.local_processing_approval')
    return c


def render(c, *, v2=False, disk=None):
    template = (REPO / ('deploy/vector-pilot-v2.toml' if v2 else 'deploy/vector-pilot.toml')).read_text(encoding='ascii')
    for name, key in NUMERIC.items():
        marker = '${ARES_PILOT_' + name + '}'
        need(marker in template, 'pilot.vector_template')
        template = template.replace(marker, str(c[key]))
    need('${' not in template, 'pilot.vector_template')
    if disk is not None:
        need(v2,'pilot.disk_delivery_v2_required')
        old=f'buffer.type = "memory"\nbuffer.max_events = {c["vector_events"]}\n'
        need(template.count(old)==1,'pilot.disk_buffer_template')
        template=template.replace(old,f'buffer.type = "disk"\nbuffer.max_size = {disk["max_bytes"]}\n')
        template+='\n[sources.private_metrics]\ntype = "internal_metrics"\nscrape_interval_secs = 2\nnamespace = "vector"\n[sinks.private_metrics_export]\ntype = "prometheus_exporter"\ninputs = ["private_metrics"]\naddress = "127.0.0.1:9598"\n'
    return template.encode('ascii')


MIN_DISK=268435488
DISK_POLICY='pilot-v2-disk-policy.json'
def disk_policy(root,project,a):
    p=root/DISK_POLICY
    exists=p.exists() or p.is_symlink()
    if not a.disk_buffer:
        need(not exists,'pilot.disk_profile_selected')
        if a.action=='configure':need(not a.approve_persistent_raw_buffer and all(getattr(a,k) is None for k in ('vector_disk_bytes','disk_headroom_bytes','vector_shutdown_seconds','docker_stop_seconds')),'pilot.disk_explicit_required')
        return None
    need(a.delivery_v2,'pilot.disk_delivery_v2_required')
    # Fresh pilot profile only; never hide old memory or disk pending input.
    for name in ('pilot.json','pilot-vector.toml','pilot-v2.json','pilot-vector-v2.toml'):
        q=root/name;need(not q.exists() and not q.is_symlink(),'pilot.disk_fresh_profile_required')
    if a.action=='configure':
        need(a.approve_persistent_raw_buffer,'pilot.disk_persistence_approval')
        chosen={'project':project,'source':a.source,'max_bytes':a.vector_disk_bytes,'headroom_bytes':a.disk_headroom_bytes,'vector_shutdown_seconds':a.vector_shutdown_seconds,'docker_stop_seconds':a.docker_stop_seconds,'persistent_raw_approved':True}
        d={**chosen,'binding':uuid4().hex} if not exists else strict_json(read_file(p))
        need(type(d) is dict and {k:v for k,v in d.items() if k!='binding'}==chosen,'pilot.disk_configuration_changed')
    else:
        need(exists,'pilot.disk_configure_required');d=strict_json(read_file(p))
    keys={'project','source','max_bytes','headroom_bytes','vector_shutdown_seconds','docker_stop_seconds','persistent_raw_approved','binding'}
    need(type(d) is dict and set(d)==keys and d['project']==project and d['persistent_raw_approved'] is True and re.fullmatch(r'[a-f0-9]{32}',d['binding']) is not None,'pilot.disk_policy')
    for k in ('max_bytes','headroom_bytes','vector_shutdown_seconds','docker_stop_seconds'):need(type(d[k]) is int and 0<d[k]<=2**63-1,'pilot.disk_policy')
    need(d['max_bytes']>=MIN_DISK and d['docker_stop_seconds']>d['vector_shutdown_seconds'],'pilot.disk_policy')
    return d

def disk_volume(root,project,disk,env,compose,*,install=False,headroom=False,marker_only=False):
    name=project+'_vector-buffer';path=root/'pilot-v2-disk-ready.json';receipt={'project':project,'volume':name,'binding':disk['binding']}
    ready=path.exists() or path.is_symlink()
    if ready:need(strict_json(read_file(path))==receipt,'pilot.disk_receipt')
    names=run(['docker','volume','ls','--filter','name='+name,'--format','{{.Name}}'],env=env,collect=True).decode().splitlines()
    if name not in names:
        need(install and not ready,'pilot.disk_volume_missing')
        run(['docker','volume','create','--driver','local','--label','com.docker.compose.project='+project,'--label','com.docker.compose.volume=vector-buffer','--label','com.ares.disk.binding='+disk['binding'],name],env=env,reason='pilot.disk_volume_create')
    for label,wanted in [('com.docker.compose.project',project),('com.docker.compose.volume','vector-buffer'),('com.ares.disk.binding',disk['binding'])]:
        got=run(['docker','volume','inspect',name,'--format','{{ index .Labels "'+label+'" }}'],env=env,collect=True).decode().strip();need(got==wanted,'pilot.disk_volume_identity')
    got=run(['docker','volume','inspect',name,'--format','{{.Driver}}'],env=env,collect=True).decode().strip();need(got=='local','pilot.disk_volume_driver')
    got=strict_json(run(['docker','volume','inspect',name,'--format','{{json .Options}}'],env=env,collect=True));need(got in (None,{}),'pilot.disk_volume_options')
    args=('run','--rm','--no-deps','--pull','never','-T','vector-buffer-check')
    if not ready:
        need(install,'pilot.disk_install_required')
        try:compose(*args,'--marker-only',collect=True,reason='pilot.disk_volume_unready')
        except PilotError:
            compose('run','--rm','--no-deps','--pull','never','-T','vector-buffer-init',reason='pilot.disk_volume_init')
        compose(*args,'--marker-only',collect=True,reason='pilot.disk_volume_unready')
        write_once(path,json_bytes(receipt))
    verified=strict_json(compose(*args,'--marker-only',collect=True,reason='pilot.disk_volume_unready'))
    need(verified=={'buffer_mode':'disk','volume_binding_verified':True},'pilot.disk_volume_unready')
    if marker_only:return verified
    try:
        return strict_json(compose(*args,*(['--require-headroom'] if headroom else []),collect=True,reason='pilot.disk_storage_unavailable'))
    except PilotError:
        if headroom:raise
        return {**verified,'storage_metadata':'unavailable'}

def disk_container(project,env,compose,*,require=False):
    raw=compose('ps','-a','-q','vector',collect=True).decode().split()
    if not raw:
        need(not require,'pilot.disk_vector_container_missing')
        return
    need(len(raw)==1 and re.fullmatch(r'[a-f0-9]{12,64}',raw[0]),'pilot.disk_vector_container')
    def inspect(fmt):
        return strict_json(run(['docker','inspect',raw[0],'--format',fmt],env=env,collect=True))
    mounts=inspect('{{json .Mounts}}')
    buf=[m for m in mounts if m.get('Destination')=='/var/lib/vector']
    conf=[m for m in mounts if m.get('Destination')=='/etc/vector/pilot.toml']
    need(len(buf)==1 and buf[0].get('Type')=='volume'
         and buf[0].get('Name')==project+'_vector-buffer' and buf[0].get('RW') is True,
         'pilot.disk_vector_mount')
    need(len(conf)==1 and conf[0].get('Type')=='bind' and conf[0].get('Source')==env['ARES_PILOT_VECTOR_CONFIG']
         and conf[0].get('RW') is False,'pilot.disk_vector_config_mount')
    tmpfs=inspect('{{json .HostConfig.Tmpfs}}')
    need(tmpfs is None or '/var/lib/vector' not in tmpfs,'pilot.disk_vector_tmpfs')
    expected=run(['docker','image','inspect',env['ARES_PILOT_VECTOR_IMAGE'],'--format','{{.Id}}'],env=env,collect=True).decode().strip()
    need(inspect('{{json .Image}}')==expected,'pilot.disk_vector_image')
    need(inspect('{{json .Config.Cmd}}')==['--config','/etc/vector/pilot.toml','--require-healthy','true',
         '--graceful-shutdown-limit-secs',env['ARES_PILOT_VECTOR_SHUTDOWN_SECONDS']],'pilot.disk_vector_command')
    need(inspect('{{json .HostConfig.LogConfig.Type}}')=='none','pilot.disk_vector_logging')
    mappings=inspect('{{json .HostConfig.PortBindings}}')
    wanted={k:[{'HostIp':env['ARES_PILOT_LISTEN'],'HostPort':env['ARES_PILOT_PORT']}] for k in ('5514/tcp','5514/udp')}
    need(mappings==wanted,'pilot.disk_vector_ports')

def disk_metrics(compose):
    return strict_json(compose('run','--rm','--no-deps','--pull','never','-T','vector-buffer-metrics',
                               collect=True,timeout=10,reason='pilot.disk_metrics_unavailable'))

def observed_drain(compose,wait_seconds):
    need(type(wait_seconds) is int and wait_seconds>0,'pilot.disk_drain_wait')
    deadline=time.monotonic()+wait_seconds
    prev=None
    while time.monotonic()<deadline:
        metrics=disk_metrics(compose)['observed_metrics']
        received=metrics.get('buffer_received_events_total')
        if metrics.get('buffer_size_events')==0 and received is not None:
            if prev is not None and received==prev:return {"buffer_mode":"disk","observed_empty":True,"observed_metrics":metrics}
            prev=received
        else:prev=None
        remaining=deadline-time.monotonic()
        if remaining<=2:break
        time.sleep(min(3,remaining))
    raise PilotError('pilot.disk_drain_not_observed')

def ci_diagnostic_output(raw, password):
    if not raw:
        return
    # Fresh synthetic, pre-input only. Never print the local NATS credential
    # or bearer header, even if a daemon includes it in an error message.
    raw = raw.replace(password.encode(), b'[redacted]')
    raw = re.sub(rb'(?i)authorization:[^\r\n]*', b'Authorization: [redacted]', raw)
    raw = re.sub(rb'(?i)bearer [A-Za-z0-9._-]+', b'Bearer [redacted]', raw)
    raw = re.sub(rb'[^\x09\x0a\x0d\x20-\x7e]', b'?', raw)
    sys.stderr.buffer.write(raw[-16384:] + b'\n')


def run(args, *, env=None, collect=False, reason='pilot.docker_failed', timeout=None,
        combine_stderr=False, ci_failure_password=None,input_bytes=None):
    try:
        p = subprocess.run(args, env=env, stdout=subprocess.PIPE if collect or ci_failure_password else subprocess.DEVNULL,
                           stderr=subprocess.STDOUT if combine_stderr or ci_failure_password else subprocess.DEVNULL,
                           check=False, timeout=timeout,**({'stdin':subprocess.DEVNULL} if input_bytes is None else {'input':input_bytes}))
    except subprocess.TimeoutExpired as e:
        if ci_failure_password:
            ci_diagnostic_output(e.stdout, ci_failure_password)
        raise PilotError(reason) from None
    if p.returncode and ci_failure_password:
        ci_diagnostic_output(p.stdout, ci_failure_password)
    need(p.returncode == 0, reason)
    return p.stdout if collect else None


def control_script(name,action,root,env,*,timeout=None):
    return run([sys.executable,str(REPO/'scripts'/name),action,str(root)],env=env,collect=True,
               reason='pilot.'+name.removesuffix('.py').replace('-','_')+'_'+action+'_failed',timeout=timeout)


def service_state(project,service,env):
    ids=run(['docker','ps','-a','--filter','label=com.docker.compose.project='+project,
             '--filter','label=com.docker.compose.service='+service,'--format','{{.ID}}'],env=env,collect=True).decode().splitlines()
    if not ids:return {'state':'absent','running':False}
    if len(ids)!=1:return {'state':'ambiguous','running':False}
    need(re.fullmatch(r'[0-9a-f]{12,64}',ids[0]) is not None,'pilot.service_state')
    data=run(['docker','inspect','--format','{{.State.Status}} {{.State.Running}} {{.State.Restarting}} {{.State.ExitCode}} {{.RestartCount}}',ids[0]],env=env,collect=True).decode().split()
    need(len(data)==5 and data[0] in ('created','restarting','running','removing','paused','exited','dead') and data[1] in ('true','false') and data[2] in ('true','false') and all(re.fullmatch(r'[0-9]{1,12}',x) for x in data[3:]),'pilot.service_state')
    return {'state':data[0],'running':data[0]=='running' and data[1]=='true' and data[2]=='false','exit_code':int(data[3]),'restart_count':int(data[4])}

def engine(env):
    need(sys.platform.startswith('linux') and not os.getenv('DOCKER_HOST')
         and not os.getenv('DOCKER_CONTEXT'), 'pilot.local_linux_docker')
    context = run(['docker', 'context', 'show'], env=env, collect=True).decode().strip()
    endpoint = run(['docker', 'context', 'inspect', context, '--format', '{{.Endpoints.docker.Host}}'],
                   env=env, collect=True).decode().strip()
    need(endpoint.startswith('unix:///'), 'pilot.local_linux_docker')
    need(run(['docker', 'info', '--format', '{{.OSType}}'], env=env, collect=True).strip() == b'linux',
         'pilot.local_linux_docker')
    opts = strict_json(run(['docker', 'info', '--format', '{{json .SecurityOptions}}'], env=env, collect=True))
    need(type(opts) is list and all(type(x) is str for x in opts)
         and not any('rootless' in x or 'userns' in x for x in opts), 'pilot.rootful_docker_required')
    version = run(['docker', 'version', '--format', '{{.Server.Version}}'], env=env, collect=True).decode().strip()
    m = re.match(r'(\d+)\.', version)
    # Before Engine 28, same-L2 hosts could reach published localhost ports.
    need(m is not None and int(m[1]) >= 28, 'pilot.engine_28_required')


def pin_vector(root, env, *, install=False):
    receipt = root / 'vector-image.json'
    if receipt.exists() or receipt.is_symlink():
        d = strict_json(read_file(receipt))
        need(type(d) is dict and set(d) == {'image', 'id'} and DIGEST.fullmatch(d['image'])
             and IMAGE_ID.fullmatch(d['id']), 'pilot.vector_pin')
        if install:
            run(['docker', 'pull', d['image']], env=env, reason='pilot.vector_pull')
    else:
        need(install, 'pilot.install_required')
        run(['docker', 'pull', TAG], env=env, reason='pilot.vector_pull')
        dr = strict_json(run(['docker', 'image', 'inspect', TAG, '--format', '{{json .RepoDigests}}'],
                             env=env, collect=True))
        refs = [r for r in dr if DIGEST.fullmatch(r)]
        need(len(refs) == 1, 'pilot.vector_digest')
        image_id = run(['docker', 'image', 'inspect', refs[0], '--format', '{{.Id}}'],
                       env=env, collect=True).decode().strip()
        need(IMAGE_ID.fullmatch(image_id), 'pilot.vector_id')
        d = {'image': refs[0], 'id': image_id}
        write_once(receipt, json_bytes(d))
    actual = run(['docker', 'image', 'inspect', d['image'], '--format', '{{.Id}}'],
                 env=env, collect=True).decode().strip()
    need(actual == d['id'], 'pilot.vector_id_changed')
    return d['image']


def vector_ready(compose, env, config, *, wait_seconds=180):
    """Probe only the owner-selected local listener, with zero payload."""
    deadline = time.monotonic() + wait_seconds
    last = 'pilot.vector_container_unavailable'
    expected = f"{config['listen']}:{config['port']}"
    while time.monotonic() < deadline:
        try:
            def command(*args):
                return compose(*args, collect=True, timeout=max(.1, min(5, deadline-time.monotonic())))
            cid = command('ps', '-a', '-q', 'vector').decode().strip()
            need(re.fullmatch(r'[a-f0-9]{64}', cid), 'pilot.vector_container_unavailable')
            state = strict_json(run(['docker', 'inspect', '--format',
                '{"status":{{json .State.Status}},"exit":{{.State.ExitCode}},"restarts":{{.RestartCount}}}',
                cid], env=env, collect=True, timeout=max(.1, min(5,deadline-time.monotonic()))))
            need(type(state) is dict and state.get('status') in {
                'created','running','paused','restarting','removing','exited','dead'}
                and type(state.get('exit')) is int and 0 <= state['exit'] <= 255
                and type(state.get('restarts')) is int and state['restarts'] >= 0,
                'pilot.vector_state_unavailable')
            last = ('pilot.vector_state=' + state['status'] + ';exit=' + str(state['exit'])
                    + ';restarts=' + str(state['restarts']))
            if state['status'] == 'running':
                for protocol in ('tcp','udp'):
                    need(command('port','--protocol',protocol,'vector','5514').decode().strip()
                         == expected, 'pilot.vector_port_mapping')
                try:
                    with socket.create_connection((config['listen'],config['port']),
                                                  timeout=max(.1,min(2,deadline-time.monotonic()))):
                        pass
                except OSError:
                    last = 'pilot.vector_tcp_unready;' + last
                else:
                    return
        except (PilotError, OSError, ValueError, UnicodeError) as e:
            last = str(e) if isinstance(e, PilotError) else 'pilot.vector_state_unavailable'
        remaining = deadline-time.monotonic()
        if remaining > 0:
            time.sleep(min(1,remaining))
    raise PilotError(last)


def live_receipt(root,project):
    path=root/'pilot-live-origin.json'
    if not path.exists() and not path.is_symlink():return None
    d=strict_json(read_file(path))
    need(type(d) is dict and set(d)=={'project','source','policy_digest','collector_config_sha256','generation_id'}
         and d['project']==project and type(d['source']) is str and SHA256.fullmatch(d['policy_digest'])
         and SHA256.fullmatch(d['collector_config_sha256']) and UUID.fullmatch(d['generation_id']),
         'pilot.live_origin_receipt')
    return d

def live_policy_document(path,sha,expected):
    raw=read_file(path,maxbytes=2*1024*1024)
    need(SHA256.fullmatch(sha) is not None and hashlib.sha256(raw).hexdigest()==sha,'pilot.live_policy_sha')
    doc=strict_json(raw)
    need(type(doc) is dict and all(doc.get(k)==v for k,v in expected.items()),'pilot.live_policy_binding')
    return raw,doc

def live_policy_stdin(module,flag,sha,*,per_occurrence=False):
    # The only dynamic argv value is a verified SHA, never policy bytes/path.
    helper=("import os,pathlib,sys,tempfile; from "+module+" import main; "
        "b=sys.stdin.buffer.read(2*1024*1024+1); assert 0<len(b)<=2*1024*1024; "
        "t=tempfile.TemporaryDirectory(); p=pathlib.Path(t.name)/'policy.json'; "
        "fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); f=os.fdopen(fd,'wb'); f.write(b); f.close(); "
        "raise SystemExit(main(['--root','/var/lib/ares','approve','--policy',str(p),'--sha256',sys.argv[1],"+repr(flag)+(",'--approve-per-occurrence-research'" if per_occurrence else "")+"]))")
    return ('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','operator','-c',helper,sha)

def live_container(project,env,compose,*,require=False):
    """Verify actual existing collector/ingress identity; never replace it."""
    for service in ('vector','ingress'):
        ids=compose('ps','-a','-q',service,collect=True).decode().split()
        if not ids:
            need(not require,'pilot.live_container_missing');continue
        need(len(ids)==1 and re.fullmatch(r'[a-f0-9]{12,64}',ids[0]),'pilot.live_container_identity')
        def inspect(fmt):
            return strict_json(run(['docker','inspect',ids[0],'--format',fmt],env=env,collect=True))
        labels=inspect('{{json .Config.Labels}}')
        need(labels.get('com.docker.compose.project')==project and labels.get('com.docker.compose.service')==service,'pilot.live_container_identity')
        mounts=inspect('{{json .Mounts}}')
        if service=='vector':
            if 'ARES_PILOT_DISK_BINDING' in env:
                disk_container(project,env,compose,require=True);continue
            conf=[m for m in mounts if m.get('Destination')=='/etc/vector/pilot.toml']
            need(len(conf)==1 and conf[0].get('Type')=='bind' and conf[0].get('Source')==env['ARES_PILOT_VECTOR_CONFIG']
                 and conf[0].get('RW') is False and not any(m.get('Type')=='volume' and m.get('Destination')=='/var/lib/vector' for m in mounts),
                 'pilot.live_vector_config_mount')
            tmpfs=inspect('{{json .HostConfig.Tmpfs}}') or {}
            data=[m for m in mounts if m.get('Destination')=='/var/lib/vector']
            need((('/var/lib/vector' in tmpfs) or (len(data)==1 and data[0].get('Type')=='tmpfs'))
                 and all(m.get('Type')=='tmpfs' for m in data),'pilot.live_vector_memory_mount')
            image=run(['docker','image','inspect',env['ARES_PILOT_VECTOR_IMAGE'],'--format','{{.Id}}'],env=env,collect=True).decode().strip()
            need(inspect('{{json .Image}}')==image and inspect('{{json .Config.Cmd}}')==['--config','/etc/vector/pilot.toml','--require-healthy','true']
                 and inspect('{{json .HostConfig.LogConfig.Type}}')=='none','pilot.live_vector_identity')
            mappings=inspect('{{json .HostConfig.PortBindings}}')
            expected={k:[{'HostIp':env['ARES_PILOT_LISTEN'],'HostPort':env['ARES_PILOT_PORT']}] for k in ('5514/tcp','5514/udp')}
            need(mappings==expected,'pilot.live_vector_ports')
        else:
            expected=['--bind','0.0.0.0','--allow-nonloopback','--port','5515','--source',env['ARES_PILOT_SOURCE'],
                 '--approve-local-processing','--batch-rows',env['ARES_PILOT_BATCH_ROWS'],'--idle-timeout-seconds',env['ARES_PILOT_IDLE_SECONDS'],
                 '--delivery-v2','--live-origin-policy-digest',env['ARES_PILOT_LIVE_ORIGIN_DIGEST'],'--collector-config-sha256',env['ARES_PILOT_LIVE_CONFIG_SHA256']]
            image=run(['docker','image','inspect',project+'-operator','--format','{{.Id}}'],env=env,collect=True).decode().strip()
            need(inspect('{{json .Image}}')==image and inspect('{{json .Config.Cmd}}')==expected
                 and inspect('{{json .HostConfig.PortBindings}}') in (None,{}),'pilot.live_ingress_identity')
            state=[m for m in mounts if m.get('Destination')=='/var/lib/ares']
            need(len(state)==1 and state[0].get('Type')=='volume' and state[0].get('Name')==project+'_runtime-state'
                 and state[0].get('RW') is True,'pilot.live_runtime_mount')

def search_catalog(path,sha):
    raw=read_file(path,maxbytes=65536)
    need(SHA256.fullmatch(sha) is not None and hashlib.sha256(raw).hexdigest()==sha,'pilot.search_catalog_sha')
    doc=strict_json(raw)
    need(type(doc) is dict and set(doc)==SEARCH_FIELDS|{'format'} and doc['format']==SEARCH_CATALOG,'pilot.search_catalog')
    need(all(type(doc[k]) is int and doc[k]>0 for k in SEARCH_FIELDS-{'topics'}),'pilot.search_catalog')
    need(type(doc['topics']) is list and 0<len(doc['topics'])<=128 and doc['max_queries']<=len(doc['topics'])
         and doc['max_results']<=10 and doc['timeout_seconds']<=60 and doc['max_response_bytes']<=2*1024*1024
         and doc['max_result_chars']<=2048,'pilot.search_catalog')
    need(all(type(t) is dict and set(t)=={'id','label','public_query'} and all(type(t[k]) is str and t[k] for k in t)
             for t in doc['topics']),'pilot.search_catalog')
    return doc


def search_settings(root,*,create=False):
    d=root/SEARCH_CONFIG
    if create and not d.exists() and not d.is_symlink():d.mkdir(mode=0o700)
    private_dir(d);path=d/'settings.yml'
    def render(key):
        return ('use_default_settings: true\ngeneral:\n  debug: false\nserver:\n  bind_address: "0.0.0.0"\n'
                '  port: 8080\n  secret_key: "'+key+'"\n  limiter: false\n  public_instance: false\n'
                '  image_proxy: false\nsearch:\n  formats: [html, json]\n').encode('ascii')
    if create and not path.exists() and not path.is_symlink():write_once(path,render(secrets.token_hex(32)),mode=0o644)
    raw=read_file(path,private=False,maxbytes=4096)
    need(stat.S_IMODE(path.lstat().st_mode)==0o644,'pilot.search_settings_mode')
    m=re.search(rb'  secret_key: "([a-f0-9]{64})"\n',raw)
    need(m is not None and raw==render(m[1].decode('ascii')),'pilot.search_settings')
    return d,hashlib.sha256(raw).hexdigest()


def search_receipt(root,project,live,service_configured):
    path=root/SEARCH_MARKER
    if not path.exists() and not path.is_symlink():return None
    d=strict_json(read_file(path));fields={'project','source','origin_policy_digest','catalog_sha256','policy_digest','settings_sha256','image_id'}
    need(type(d) is dict and set(d)==fields and service_configured and live is not None
         and d['project']==project and d['source']==live['source'] and d['origin_policy_digest']==live['policy_digest']
         and all(type(d[k]) is str and SHA256.fullmatch(d[k]) for k in ('catalog_sha256','policy_digest','settings_sha256'))
         and type(d['image_id']) is str and IMAGE_ID.fullmatch(d['image_id']),'pilot.search_receipt')
    _,sha=search_settings(root);need(sha==d['settings_sha256'],'pilot.search_settings_changed')
    return d


def search_image(env,*,pull=False):
    if pull:run(['docker','pull',SEARCH_IMAGE],env=env,reason='pilot.search_image_pull',timeout=300)
    image=run(['docker','image','inspect',SEARCH_IMAGE,'--format','{{.Id}}'],env=env,collect=True,
              reason='pilot.search_image_missing').decode().strip()
    need(IMAGE_ID.fullmatch(image) is not None,'pilot.search_image_identity')
    return image


def search_container(project,env,compose,receipt,*,require=False,healthy=False):
    ids=compose('ps','-a','-q','searxng',collect=True).decode().split()
    if not ids:
        need(not require,'pilot.search_container_missing');return {'running':False,'health':'absent'}
    need(len(ids)==1 and re.fullmatch(r'[a-f0-9]{12,64}',ids[0]),'pilot.search_container_identity')
    def inspect(fmt):
        return strict_json(run(['docker','inspect',ids[0],'--format',fmt],env=env,collect=True))
    labels=inspect('{{json .Config.Labels}}');need(labels.get('com.docker.compose.project')==project and labels.get('com.docker.compose.service')=='searxng','pilot.search_container_identity')
    need(inspect('{{json .Image}}')==receipt['image_id'] and inspect('{{json .HostConfig.PortBindings}}') in (None,{})
         and inspect('{{json .HostConfig.LogConfig.Type}}')=='none','pilot.search_container_identity')
    mounts=inspect('{{json .Mounts}}');conf=[m for m in mounts if m.get('Destination')=='/etc/searxng']
    need(len(conf)==1 and conf[0].get('Type')=='bind' and conf[0].get('Source')==env['ARES_SEARXNG_CONFIG_DIR'] and conf[0].get('RW') is False
         and all(m.get('Destination') in ('/etc/searxng','/var/cache/searxng') for m in mounts),'pilot.search_container_mount')
    network=inspect('{{json .NetworkSettings.Networks}}')
    need(set(network)=={project+'_parser-search',project+'_parser-search-egress'},'pilot.search_container_network')
    for name,internal in ((project+'_parser-search',True),(project+'_parser-search-egress',False)):
        value=strict_json(run(['docker','network','inspect',name,'--format','{{json .Internal}}'],env=env,collect=True))
        need(value is internal,'pilot.search_network_isolation')
    environment=inspect('{{json .Config.Env}}')
    need(type(environment) is list and all(not x.split('=',1)[0].startswith(('ARES_','PARSER_','EMBED_','OPENAI_')) for x in environment),'pilot.search_container_environment')
    st=inspect('{{json .State}}');result={'running':st.get('Running') is True,'health':(st.get('Health') or {}).get('Status','unknown')}
    need(not healthy or (result['running'] and result['health']=='healthy'),'pilot.search_unhealthy')
    return result


def search_worker_network(project,env,compose,*,require=False):
    ids=compose('ps','-a','-q','live-parser',collect=True).decode().split()
    if not ids:need(not require,'pilot.search_worker_missing');return
    need(len(ids)==1 and re.fullmatch(r'[a-f0-9]{12,64}',ids[0]),'pilot.search_worker_identity')
    networks=strict_json(run(['docker','inspect',ids[0],'--format','{{json .NetworkSettings.Networks}}'],env=env,collect=True))
    need({project+'_parser-search',project+'_live-provider-egress'}<=set(networks),'pilot.search_worker_requires_explicit_recreate')
    need(strict_json(run(['docker','network','inspect',project+'_parser-search','--format','{{json .Internal}}'],env=env,collect=True)) is True,
         'pilot.search_network_isolation')


def embedding_worker_network(project,env,compose,*,require=False):
    ids=compose('ps','-a','-q','live-parser',collect=True).decode().split()
    if not ids:need(not require,'pilot.embedding_worker_missing');return
    need(len(ids)==1 and re.fullmatch(r'[a-f0-9]{12,64}',ids[0]),'pilot.embedding_worker_identity')
    networks=strict_json(run(['docker','inspect',ids[0],'--format','{{json .NetworkSettings.Networks}}'],env=env,collect=True))
    need({project+'_k01',project+'_live-provider-egress'}<=set(networks),'pilot.embedding_worker_requires_explicit_recreate')
    need(strict_json(run(['docker','network','inspect',project+'_k01','--format','{{json .Internal}}'],env=env,collect=True)) is True,'pilot.embedding_network_isolation')
    mounts=strict_json(run(['docker','inspect',ids[0],'--format','{{json .Mounts}}'],env=env,collect=True))
    app=[m for m in mounts if m.get('Destination')=='/run/k01/app']
    need(len(app)==1 and app[0].get('RW') is False and app[0].get('Source')==str(Path(env['ARES_K01_SECRET_DIR'])/'app') and not any(m.get('Destination') in ('/run/k01/admin','/run/k01/migrate') for m in mounts),'pilot.embedding_application_credential')


def parse(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = p.add_subparsers(dest='action', required=True)
    for name in ('configure', 'install', 'activate-horizon', 'start', 'status', 'url', 'logs', 'stop', 'drain',*sorted(LIVE_ACTIONS|SERVICE_ACTIONS|SEARCH_ACTIONS)):
        q = sub.add_parser(name, allow_abbrev=False)
        q.add_argument('installation', type=Path)
        q.add_argument('--delivery-v2',action='store_true',help='select distinct V2 config and private overlay')
        q.add_argument('--disk-buffer',action='store_true',help='select explicitly approved V2 persistent raw-bearing queue')
        q.add_argument('--control-profile',action='store_true',help='select opt-in persistent K01/Temporal control instead of standalone collector')
        q.add_argument('--pg-control-profile',action='store_true',help='use explicit PostgreSQL authority; never start legacy owners')
        if name in {'approve-live-origin','approve-live-family'}:
            q.add_argument('--policy',type=Path,required=True)
            q.add_argument('--policy-sha256',required=True)
            q.add_argument('--approve-local-live-origin' if name=='approve-live-origin' else '--approve-local-family-observation',required=True,action='store_true')
            if name=='approve-live-origin':q.add_argument('--approve-per-occurrence-research',action='store_true')
        if name in {'revoke-live-origin','revoke-live-family'}:
            q.add_argument('--approve',required=True,action='store_true')
        if name=='live-family-tick':q.add_argument('--limit',type=int,required=True)
        if name=='provision-live-learning':
            q.add_argument('--approve-live-neuraldeep',required=True,action='store_true')
            for k in ('deadline','timeout','model-calls','tool-calls','poll-seconds','parallel','expires-at-epoch','max-jobs'):
                q.add_argument('--'+k,type=int,required=True)
            q.add_argument('--max-provider-handoffs',type=int)
        if name=='provision-live-embedding':
            q.add_argument('--approve-live-embedding',required=True,action='store_true')
            for k in ('expires-at-epoch','timeout-seconds','lease-seconds'):q.add_argument('--'+k,type=int,required=True)
        if name=='start-live-learning':q.add_argument('--approve-live-neuraldeep',required=True,action='store_true')
        if name=='stop-live-learning':q.add_argument('--approve',required=True,action='store_true')
        if name=='provision-live-search':
            q.add_argument('--catalog',type=Path,required=True)
            q.add_argument('--catalog-sha256',required=True)
            q.add_argument('--expires-at-epoch',type=int,required=True)
            q.add_argument('--approve-public-query-egress',action='store_true',required=True)
        if name in {'stop-live-search','revoke-live-search'}:q.add_argument('--approve',required=True,action='store_true')
        if name=='smoke-live-search':
            q.add_argument('--topic',required=True)
            q.add_argument('--approve-public-query-smoke',required=True,action='store_true')

        if name=='drain':
            q.add_argument('--approve-sources-quiesced',action='store_true',required=True)
            q.add_argument('--wait-seconds',type=int,required=True)
        if name=='activate-horizon':
            for k in ('delivery-horizon-seconds','clock-skew-seconds','min-completed-age-seconds','max-tombstones'):
                q.add_argument('--'+k,type=int,required=True)
            q.add_argument('--approve-v2-expiring-delivery-horizon',required=True,action='store_true')
            q.add_argument('--approve-discard-unexported-complete',required=True,action='store_true')
        if name == 'start':
            q.add_argument('--ci-synthetic-startup-diagnostics', action='store_true',
                           help='fresh loopback synthetic CI only; show pre-input Vector startup logs on failure')
        if name == 'configure':
            q.add_argument('--source', required=True)
            q.add_argument('--listen', default='127.0.0.1')
            q.add_argument('--port', type=int, required=True)
            q.add_argument('--trusted-private-link', action='store_true')
            q.add_argument('--approve-public-vector-ingress', action='store_true')
            q.add_argument('--approve-local-processing', action='store_true')
            q.add_argument('--vector-events',type=int)
            q.add_argument('--approve-persistent-raw-buffer',action='store_true')
            for k in ('vector-disk-bytes','disk-headroom-bytes','vector-shutdown-seconds','docker-stop-seconds'):
                q.add_argument('--'+k,type=int)
            for k in ('batch-rows', 'frame-bytes', 'idle-seconds',
                      'http-timeout-seconds', 'retry-attempts'):
                q.add_argument('--' + k, type=int, required=True)
    return p.parse_args(argv)


def main(argv=None):
    a = parse(argv)
    root = a.installation
    try:
        # Consume this explicitly approved secret before any Docker subprocess
        # can inherit the pipe. All other child stdin is closed.
        raw_key=None
        if a.action in {'provision-live-learning','provision-live-embedding'}:
            raw_key=sys.stdin.buffer.read(4097);need(0<len(raw_key)<=4096,'pilot.live_learning_key')
        project, password = installation(root)
        pg_marker=os.path.lexists(root/'pg-control-config.json')
        pg_lifecycle={'start','status','logs','stop'}
        need(not a.pg_control_profile or (pg_marker and a.control_profile and a.delivery_v2 and a.disk_buffer and a.action in pg_lifecycle),'pilot.pg_control_profile')
        need(not pg_marker or (a.action not in pg_lifecycle|SERVICE_ACTIONS|SEARCH_ACTIONS|LIVE_ACTIONS or a.pg_control_profile),'pilot.postgres_authority_requires_explicit_profile')
        live=live_receipt(root,project)
        service_marker=root/'pilot-live-service.json';service_configured=False
        if service_marker.exists() or service_marker.is_symlink():
            sm=strict_json(read_file(service_marker));need(sm=={'project':project,'source':live['source'] if live else None,'configured':True},'pilot.live_learning_marker')
            service_configured=True
        search=search_receipt(root,project,live,service_configured)
        need(a.action not in SEARCH_ACTIONS or (service_configured and live is not None and a.delivery_v2 and a.disk_buffer and a.control_profile),'pilot.search_requires_live_service')
        need(a.action not in SEARCH_ACTIONS-{'provision-live-search'} or search is not None,'pilot.search_not_configured')

        need((live is None and a.action not in LIVE_ACTIONS) or a.delivery_v2,'pilot.live_origin_v2_required')
        need(a.action not in SERVICE_ACTIONS or (live is not None and a.delivery_v2 and a.disk_buffer and a.control_profile),'pilot.live_learning_requires_attested_disk_control')
        need(not (a.action in {'approve-live-family','live-family-status','live-family-tick','revoke-live-family'} and (a.disk_buffer or a.control_profile)),'pilot.live_family_v2_memory_only')
        need(live is None or a.action!='activate-horizon','pilot.live_origin_horizon_already_bound')
        need(not a.control_profile or (a.delivery_v2 and a.disk_buffer and a.action in {'install','start','status','stop','logs','url','drain','live-origin-info','approve-live-origin','revoke-live-origin',*SERVICE_ACTIONS,*SEARCH_ACTIONS}),'pilot.control_profile_requires_v2_disk_lifecycle')
        conf, vf = ((root/'pilot-v2-disk.json',root/'pilot-vector-v2-disk.toml') if a.disk_buffer
                    else (root/'pilot-v2.json',root/'pilot-vector-v2.toml') if a.delivery_v2
                    else (root/'pilot.json',root/'pilot-vector.toml'))
        need(a.action!='activate-horizon' or a.delivery_v2,'pilot.v2_explicit_required')
        need(a.action!='drain' or a.disk_buffer,'pilot.disk_explicit_required')
        if a.action == 'configure':
            need(a.vector_events is None if a.disk_buffer else a.vector_events is not None,'pilot.buffer_mode_limits')
            need(not a.approve_public_vector_ingress or (a.delivery_v2 and a.disk_buffer),'pilot.public_bind_v2_disk_only')
            c = validated({'source': a.source, 'listen': a.listen, 'port': a.port,
                           'trusted_private_link': a.trusted_private_link, 'batch_rows': a.batch_rows,
                           'frame_bytes': a.frame_bytes, 'vector_events': a.batch_rows if a.disk_buffer else a.vector_events,
                           'idle_seconds': a.idle_seconds, 'http_timeout_seconds': a.http_timeout_seconds,
                           'retry_attempts': a.retry_attempts,
                           'local_processing_authorized': a.approve_local_processing,
                           **({'public_vector_ingress':True} if a.approve_public_vector_ingress else {})})
            disk=disk_policy(root,project,a)
            rendered=render(c,v2=a.delivery_v2,disk=disk)
            if live is not None:
                need(c['source']==live['source'] and hashlib.sha256(rendered).hexdigest()==live['collector_config_sha256'],'pilot.live_origin_configuration_changed')
            if disk is not None:write_once(root/DISK_POLICY,json_bytes(disk))
            write_once(conf, json_bytes(c))
            write_once(vf, rendered, mode=0o444)
            print('Pilot configuration saved; install/start are explicit.')
            return 0
        disk=disk_policy(root,project,a)
        c = validated(strict_json(read_file(conf)))
        if c.get('public_vector_ingress'):
            need(a.delivery_v2 and a.disk_buffer,'pilot.public_bind_v2_disk_only')
            if a.action=='start':
                local=run(['ip','-j','address','show'],env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C'},collect=True,reason='pilot.public_address_unavailable')
                interfaces=strict_json(local)
                need(type(interfaces) is list and any(addr.get('family')=='inet' and addr.get('local')==c['listen']
                    for interface in interfaces for addr in interface.get('addr_info',[])),'pilot.public_address_unassigned')

        need(disk is None or c['source']==disk['source'],'pilot.disk_policy')
        rendered=read_file(vf,private=False)
        need(rendered == render(c,v2=a.delivery_v2,disk=disk), 'pilot.vector_configuration_changed')
        config_sha=hashlib.sha256(rendered).hexdigest()
        if live is not None:need(c['source']==live['source'] and config_sha==live['collector_config_sha256'],'pilot.live_origin_configuration_changed')
        # Host-only Docker invocation, no provider credentials or ambient Compose overrides.
        allow = {'PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'DOCKER_CONFIG', 'XDG_RUNTIME_DIR'}
        env = {k: v for k, v in os.environ.items() if k in allow}
        engine(env)
        def running(service):
            return bool(run(['docker','ps','--filter','label=com.docker.compose.project='+project,
                             '--filter','label=com.docker.compose.service='+service,'--format','{{.ID}}'],env=env,collect=True).strip())
        other_owners=('worker','k01-supervisor','stand-control-ci') if a.control_profile else ('stand-control','k01-supervisor','stand-control-ci')
        if a.pg_control_profile:other_owners=('worker','k01-supervisor','stand-control-ci','stand-control','live-parser')
        if a.action in {'start','stop'}:
            need(not any(running(service) for service in other_owners),'pilot.existing_owner_must_be_stopped_explicitly')
        if a.control_profile and a.action=='install':
            need(not any(running(service) for service in ('worker','k01-supervisor','stand-control-ci','stand-control')),'pilot.existing_owner_must_be_stopped_explicitly')
        if a.control_profile and a.action in {'install','start'}:
            private_dir(root/'k01-secrets');read_file(root/'control-config.json',private=False)
        if disk is not None:
            version=run(['docker','compose','version','--short'],env=env,collect=True).decode().strip()
            m=re.match(r'v?(\d+)\.(\d+)\.(\d+)',version)
            need(m is not None and tuple(map(int,m.groups()))>=(2,24,4),'pilot.disk_compose_2_24_4_required')
        image = pin_vector(root, env, install=a.action == 'install')
        env.update(COMPOSE_PROJECT_NAME=project, ARES_STAND_NATS_PASSWORD=password,
                   ARES_PILOT_VECTOR_IMAGE=image, ARES_PILOT_VECTOR_CONFIG=str(vf),
                   ARES_PILOT_SOURCE=c['source'], ARES_PILOT_LISTEN=c['listen'],
                   ARES_PILOT_PORT=str(c['port']), ARES_PILOT_BATCH_ROWS=str(c['batch_rows']),
                   ARES_PILOT_IDLE_SECONDS=str(c['idle_seconds']))
        base = ['docker', 'compose', '--project-name', project, '--env-file', str(root / 'stand.env'),
                '-f', str(REPO / 'compose.stand.yaml'), '-f', str(REPO / 'compose.stand-worker.yaml'),
                '-f', str(REPO / 'compose.stand-pilot.yaml'), '--profile', 'operator',
                '--profile', 'worker', '--profile', 'pilot']
        if a.delivery_v2:
            base[base.index('--profile'):base.index('--profile')]=['-f',str(REPO/'compose.stand-pilot-v2.yaml')]
        if live is not None:
            env.update(ARES_PILOT_LIVE_ORIGIN_DIGEST=live['policy_digest'],ARES_PILOT_LIVE_CONFIG_SHA256=live['collector_config_sha256'])
            base[base.index('--profile'):base.index('--profile')]=['-f',str(REPO/'compose.stand-pilot-live-origin.yaml')]
        if disk is not None:
            env.update(ARES_PILOT_DISK_BINDING=disk['binding'],ARES_PILOT_DISK_VOLUME=project+'_vector-buffer',
                       ARES_PILOT_VECTOR_DISK_BYTES=str(disk['max_bytes']),ARES_PILOT_DISK_HEADROOM_BYTES=str(disk['headroom_bytes']),
                       ARES_PILOT_VECTOR_SHUTDOWN_SECONDS=str(disk['vector_shutdown_seconds']),ARES_PILOT_DOCKER_STOP_SECONDS=str(disk['docker_stop_seconds']))
            base[base.index('--profile'):base.index('--profile')]=['-f',str(REPO/'compose.stand-pilot-disk.yaml')]
            base+=['--profile','disk-tools']
        if a.action in SERVICE_ACTIONS or service_configured:
            base[base.index('--profile'):base.index('--profile')]=['-f',str(REPO/'compose.stand-live-service.yaml')]
        embedding_marker=root/'pilot-live-embedding.json'
        embedding_configured=embedding_marker.exists() or embedding_marker.is_symlink()
        if embedding_configured:need(strict_json(read_file(embedding_marker))=={'project':project,'source':c['source'],'configured':True},'pilot.embedding_marker')
        if embedding_configured or a.action=='provision-live-embedding':
            need(service_configured and a.control_profile,'pilot.embedding_requires_live_k01')
            ki=strict_json(read_file(root/'k01-postgres-image.json'));need(type(ki) is dict and set(ki)=={'image','id'} and IMAGE_ID.fullmatch(ki['id']) and ki['image'].startswith('postgres@sha256:'),'pilot.embedding_k01_image')
            private_dir(root/'k01-secrets');env.update(ARES_K01_PG_IMAGE=ki['image'],ARES_K01_SECRET_DIR=str(root/'k01-secrets'))
            base[base.index('--profile'):base.index('--profile')]=['-f',str(REPO/'compose.stand-k01.yaml'),'-f',str(REPO/'compose.stand-live-embedding.yaml')]
        search_doc=None
        if search is not None or a.action=='provision-live-search':
            if a.action=='provision-live-search':
                search_doc=search_catalog(a.catalog,a.catalog_sha256)
                if search is not None:need(search['catalog_sha256']==a.catalog_sha256,'pilot.search_catalog_changed')
            sd,ssha=search_settings(root,create=a.action=='provision-live-search')
            env['ARES_SEARXNG_CONFIG_DIR']=str(sd)
            base[base.index('--profile'):base.index('--profile')]=['-f',str(REPO/'compose.stand-searxng.yaml')]
            base+=['--profile','search']
            if search is not None:
                need(search_image(env)==search['image_id'],'pilot.search_image_changed')
        def compose(*args, collect=False, reason='pilot.compose_failed', timeout=None,
                    combine_stderr=False, ci_diagnostic=False,input_bytes=None):
            return run(base + list(args), env=env, collect=collect, reason=reason,
                       timeout=timeout, combine_stderr=combine_stderr,
                       ci_failure_password=password if ci_diagnostic else None,input_bytes=input_bytes)
        def operator(cmd):
            return compose('run', '--rm', '--no-deps', '--pull', 'never', '-T', 'operator',
                           cmd, collect=True, reason='pilot.stand_unavailable')
        def existing_volume():
            volume=project+'_runtime-state'
            for label,wanted in [('com.docker.compose.project',project),('com.docker.compose.volume','runtime-state')]:
                value=run(['docker','volume','inspect',volume,'--format','{{ index .Labels "'+label+'" }}'],env=env,collect=True).decode().strip()
                need(value==wanted,'pilot.runtime_volume')

        def live_admin(module,*args):
            cmd=base+['run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','operator',
                      '-m',module,'--root','/var/lib/ares',*args]
            try:result=subprocess.run(cmd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=180,check=False)
            except subprocess.TimeoutExpired:raise PilotError('pilot.live_admin_unavailable') from None
            if result.returncode:
                # A closed exact lock-busy response is safe to distinguish;
                # no arbitrary container error or stdout is printed.
                try:body=strict_json(result.stdout)
                except (ValueError,TypeError):body=None
                raise PilotError('pilot.live_admin_busy' if body=={'error':'stand.busy'} else 'pilot.live_admin_unavailable')
            return strict_json(result.stdout)
        def origin_status():
            status=live_admin('ares_core.stand_live_origin','status')
            need(status.get('source')==c['source'] and status.get('external_model_authorized') is False
                 and type(status.get('configured')) is bool,'pilot.live_origin_status')
            if live is not None:
                need(status['configured'] and status.get('policy_digest')==live['policy_digest']
                     and status.get('generation_id')==live['generation_id']
                     and status.get('collector_config_sha256')==config_sha,'pilot.live_origin_policy_mismatch')
            return status
        if a.action in SEARCH_ACTIONS:
            existing_volume()
            if a.action=='provision-live-search':
                need(a.approve_public_query_egress and search_doc is not None,'pilot.search_approval')
                st=origin_status();need(st.get('active') is True and st.get('research_identity_mode')=='per_occurrence_v1'
                     and type(a.expires_at_epoch) is int and int(time.time())<a.expires_at_epoch<=st['expires_at_epoch'],'pilot.search_origin')
                search_worker_network(project,env,compose)
                policy={'format':'ares.parser.searxng.policy/1',**{k:st[k] for k in ('scope','source','operator_id')},
                        'expires_at_epoch':a.expires_at_epoch,'public_query_egress_authorized':True,
                        **{k:search_doc[k] for k in SEARCH_FIELDS}}
                raw=json.dumps(policy,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
                sha=hashlib.sha256(raw).hexdigest()
                image_id=search_image(env,pull=search is None)
                result=strict_json(compose(*live_policy_stdin('ares_core.stand_live_search','--approve-public-query-egress',sha),
                    input_bytes=raw,collect=True,timeout=180,reason='pilot.search_policy_approval'))
                need(result.get('configured') is True and result.get('enabled') is True and result.get('policy_digest')==sha
                     and result.get('raw_egress_authorized') is False,'pilot.search_policy_receipt')
                write_once(root/SEARCH_MARKER,json_bytes({'project':project,'source':c['source'],'origin_policy_digest':live['policy_digest'],
                    'catalog_sha256':a.catalog_sha256,'policy_digest':sha,'settings_sha256':ssha,'image_id':image_id}))
            elif a.action=='start-live-search':
                result=live_admin('ares_core.stand_live_search','status')
                need(result.get('enabled') is True and result.get('policy_digest')==search['policy_digest'],'pilot.search_policy_inactive')
                search_container(project,env,compose,search)
                compose('up','--pull','never','--no-build','--detach','--wait','--wait-timeout','180','--no-recreate','searxng',
                        reason='pilot.search_start',timeout=240)
                result={**result,'service':search_container(project,env,compose,search,require=True,healthy=True)}
            elif a.action=='stop-live-search':
                need(a.approve,'pilot.search_stop_approval')
                search_container(project,env,compose,search,require=True)
                compose('stop','searxng',reason='pilot.search_stop')
                result={'service':search_container(project,env,compose,search,require=True)}
                need(not result['service']['running'],'pilot.search_not_stopped')
            elif a.action=='revoke-live-search':
                result=live_admin('ares_core.stand_live_search','revoke','--approve')
                need(result.get('enabled') is False and result.get('policy_digest')==search['policy_digest'],'pilot.search_revoke_receipt')
            elif a.action=='smoke-live-search':
                need(a.approve_public_query_smoke and re.fullmatch(r'[a-z][a-z0-9_.-]{0,63}',a.topic),'pilot.search_smoke_approval')
                search_container(project,env,compose,search,require=True,healthy=True)
                result=strict_json(compose('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','live-parser',
                    '-m','ares_core.stand_live_search','--root','/var/lib/ares','smoke','--topic',a.topic,'--approve-public-query-smoke',
                    collect=True,timeout=180,reason='pilot.search_smoke_failed'))
                need(result.get('status')=='results' and result.get('result_count',0)>0 and result.get('model_calls')==0
                     and result.get('public_query_only') is True,'pilot.search_smoke_receipt')
            else:
                result=live_admin('ares_core.stand_live_search','status')
                need(result.get('policy_digest')==search['policy_digest'],'pilot.search_policy_receipt')
                result={**result,'service':search_container(project,env,compose,search)}
            print(json.dumps(result,sort_keys=True));return 0
        if a.action in SERVICE_ACTIONS:
            existing_volume()
            if a.action in {'provision-live-learning','start-live-learning'}:
                st=origin_status();need(st.get('active') is True and st.get('research_identity_mode')=='per_occurrence_v1','pilot.live_learning_origin')
            prefix=('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','operator','-m','ares_core.stand_live_service','--root','/var/lib/ares')
            if a.action=='provision-live-embedding':
                need(not compose('ps','-a','-q','live-parser',collect=True).strip(),'pilot.embedding_before_live_start')
                args=['--approve-live-embedding','--expires-at-epoch',str(a.expires_at_epoch),'--timeout-seconds',str(a.timeout_seconds),'--lease-seconds',str(a.lease_seconds)]
                result=strict_json(compose('run','--rm','--no-deps','--pull','never','-T','embedding-provision',*args,collect=True,input_bytes=raw_key,timeout=180))
                need(result.get('configured') is True and result.get('provider_calls_added_by_command')==0,'pilot.embedding_receipt')
                write_once(embedding_marker,json_bytes({'project':project,'source':c['source'],'configured':True}))
            elif a.action=='provision-live-learning':
                raw=raw_key;need(raw is not None,'pilot.live_learning_key')
                args=[]
                for name in ('deadline','timeout','model_calls','tool_calls','poll_seconds','parallel','expires_at_epoch','max_jobs'):
                    args+=['--'+name.replace('_','-'),str(getattr(a,name))]
                if a.max_provider_handoffs is not None:
                    need(0<a.max_provider_handoffs<=9007199254740991,'pilot.live_learning_campaign_budget');args+=['--max-provider-handoffs',str(a.max_provider_handoffs)]
                proc=subprocess.run(base+list(prefix)+['provision','--approve-live-neuraldeep',*args],env=env,input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=180,check=False)
                if proc.returncode:
                    try:
                        err=strict_json(proc.stdout);code=err.get('error','');kind=err.get('error_class','')
                        need(isinstance(code,str) and re.fullmatch(r'[a-z_]+(?:[.][a-z_]+)+',code) is not None and isinstance(kind,str) and re.fullmatch(r'[A-Za-z]+',kind) is not None,'pilot.live_learning_provision')
                    except (ValueError,TypeError,AttributeError):raise PilotError('pilot.live_learning_provision') from None
                    raise PilotError('pilot.live_learning_provision:'+code+':'+kind)
                result=strict_json(proc.stdout)
                need(result.get('configured') is True and result.get('provider_calls_added_by_command')==0,'pilot.live_learning_receipt')
                write_once(service_marker,json_bytes({'project':project,'source':c['source'],'configured':True}))
            elif a.action=='start-live-learning':
                result=strict_json(compose(*prefix,'status',collect=True,reason='pilot.live_learning_not_configured',timeout=180))
                need(result.get('configured') is True,'pilot.live_learning_not_configured')
                if search is not None:search_worker_network(project,env,compose)
                if embedding_configured:embedding_worker_network(project,env,compose)
                compose('up','--pull','never','--no-build','--detach','--no-recreate','live-parser',reason='pilot.live_learning_start')
                if search is not None:search_worker_network(project,env,compose,require=True)
                if embedding_configured:embedding_worker_network(project,env,compose,require=True)
                service=service_state(project,'live-parser',env)
                need(service['running'],'pilot.live_learning_not_running')
                result={**result,'service_running':service['running'],'service_state':service}
            elif a.action=='stop-live-learning':
                need(a.approve,'pilot.live_learning_stop_approval')
                compose('stop','live-parser',reason='pilot.live_learning_stop',timeout=3700)
                need(not running('live-parser'),'pilot.live_learning_not_stopped');result={'service_running':False}
            else:
                service=service_state(project,'live-parser',env)
                try:result=strict_json(compose(*prefix,'status',collect=True,reason='pilot.live_learning_status',timeout=180))
                except PilotError:result={'configured':service_configured,'queue':{'available':False,'reason':'live_learning_metadata_unavailable'},'provider_calls_added_by_command':0}
                result={**result,'service_running':service['running'],'service_state':service}
            print(json.dumps(result,sort_keys=True));return 0
        if a.action in LIVE_ACTIONS:
            existing_volume()
            if a.action=='live-origin-info':
                status=origin_status()
                need(not status['configured'] or status.get('collector_config_sha256')==config_sha,'pilot.live_origin_policy_mismatch')
                print(json.dumps({**status,'collector_config_sha256':config_sha},sort_keys=True));return 0
            elif a.action=='approve-live-origin':
                need(not compose('ps','-a','-q','vector','ingress',collect=True).strip(),'pilot.live_origin_fresh_receiver_required')
                for name in (('pilot.json','pilot-vector.toml','pilot-v2.json','pilot-vector-v2.toml') if a.disk_buffer else ('pilot.json','pilot-vector.toml','pilot-v2-disk.json','pilot-vector-v2-disk.toml')):
                    f=root/name;need(not f.exists() and not f.is_symlink(),'pilot.live_origin_fresh_receiver_required')
                st=strict_json(operator('status'))
                need(st.get('source')==c['source'] and st.get('active') is not None
                     and st.get('format')=='ares.local.stand/3.0.0'
                     and st['runtime'].get('delivery_horizon',{}).get('configured') is True
                     and st['runtime'].get('retirement',{}).get('accepted_lifetime')==0,'pilot.live_origin_fresh_v2_required')
                raw,doc=live_policy_document(a.policy,a.policy_sha256,{'source':c['source'],'collector_config_sha256':config_sha})
                need(a.approve_local_live_origin and UUID.fullmatch(doc['generation_id']) is not None,'pilot.live_origin_approval')
                need(not a.disk_buffer or a.approve_per_occurrence_research,'pilot.disk_live_occurrence_required')
                result=strict_json(compose(*live_policy_stdin('ares_core.stand_live_origin','--approve-local-live-origin',a.policy_sha256,per_occurrence=a.approve_per_occurrence_research),
                    input_bytes=raw,collect=True,timeout=180,reason='pilot.live_origin_approval_failed'))
                need(result.get('configured') is True and result.get('active') is True and result.get('source')==c['source']
                     and result.get('external_model_authorized') is False and result.get('collector_config_sha256')==config_sha
                     and result.get('generation_id')==doc['generation_id'] and SHA256.fullmatch(result['policy_digest']),
                     'pilot.live_origin_approval_receipt')
                need(not a.approve_per_occurrence_research or result.get('research_identity_mode')=='per_occurrence_v1','pilot.live_occurrence_receipt')
                # Verify exact returned digest against locally canonical policy content.
                expected=hashlib.sha256(json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
                need(result['policy_digest']==expected,'pilot.live_origin_approval_receipt')
                write_once(root/'pilot-live-origin.json',json_bytes({'project':project,'source':c['source'],
                    'policy_digest':result['policy_digest'],'collector_config_sha256':config_sha,'generation_id':doc['generation_id']}))
                fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
                try:os.fsync(fd)
                finally:os.close(fd)
                print(json.dumps(result,sort_keys=True));return 0
            need(live is not None,'pilot.live_origin_approval_required')
            if a.action=='revoke-live-origin':
                origin_status();result=live_admin('ares_core.stand_live_origin','revoke','--approve')
                need(result.get('revoked') is True and result.get('policy_digest')==live['policy_digest'],'pilot.live_origin_revoke_receipt')
            elif a.action=='approve-live-family':
                need(origin_status().get('active') is True,'pilot.live_origin_policy_inactive')
                raw,doc=live_policy_document(a.policy,a.policy_sha256,{'source':c['source'],'origin_policy_digest':live['policy_digest']})
                need(a.approve_local_family_observation,'pilot.live_family_approval')
                result=strict_json(compose(*live_policy_stdin('ares_core.stand_live_family','--approve-local-family-observation',a.policy_sha256),
                    input_bytes=raw,collect=True,timeout=180,reason='pilot.live_family_approval_failed'))
                need(result.get('source')==c['source'] and result.get('enabled') is True,'pilot.live_family_approval_receipt')
            elif a.action=='live-family-status':
                result=live_admin('ares_core.stand_live_family','status')
            elif a.action=='live-family-tick':
                need(type(a.limit) is int and 1<=a.limit<=128,'pilot.live_family_batch')
                result=live_admin('ares_core.stand_live_family','tick','--limit',str(a.limit))
            else:
                result=live_admin('ares_core.stand_live_family','revoke','--approve')
                need(result.get('revoked') is True,'pilot.live_family_revoke_receipt')
            print(json.dumps(result,sort_keys=True));return 0
        def wait_command(*args):
            deadline = time.monotonic() + 180
            while True:
                try:
                    return compose(*args, collect=True, reason='pilot.listener_unavailable')
                except PilotError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(1)
        def dashboard(*args):
            return ('exec', '-T', 'dashboard', 'python', '-m',
                    'ares_core.stand_pilot_dashboard', *args)
        validate = ('run', '--rm', '--no-deps', '--pull', 'never', '-T', 'vector',
                    'validate', '--deny-warnings', '--no-environment', '/etc/vector/pilot.toml')
        if a.action == 'install':
            compose('pull', 'nats')
            compose('build', 'operator')
            if disk is not None:
                disk_container(project,env,compose)
                disk_volume(root,project,disk,env,compose,install=True,headroom=True)
            compose(*validate, reason='pilot.vector_validate')
            if a.control_profile:
                control_script('stand-k01.py','install',root,env);control_script('stand-control.py','install',root,env)
            print('Images installed; exact Vector configuration validated.')
            return 0
        storage_info=None
        if disk is not None:
            disk_container(project,env,compose)
            storage_info=disk_volume(root,project,disk,env,compose,headroom=a.action=='start',marker_only=a.action in {'stop','url','logs','drain','activate-horizon'})
        if a.action=='drain':
            disk_container(project,env,compose,require=True)
            print(json.dumps(observed_drain(compose,a.wait_seconds),sort_keys=True));return 0
        if a.action=='activate-horizon':
            # Explicit, quiescent migration only. No stop, restart, or implicit loss.
            existing_volume()
            need(not compose('ps','-q','vector','ingress',collect=True).strip(),'pilot.v2_requires_stopped_collector')
            # Recovery after a crash between V3 marker and policy transaction
            # may only use this explicit activation entry point.
            inspect="from ares_core.runtime_stand import RuntimeStand; from ares_core.contracts import canonical_json; s=RuntimeStand.open('/var/lib/ares',allow_unconfigured_horizon=True); print(canonical_json(s.status()).decode()); s.close()"
            st=strict_json(compose('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','operator','-c',inspect,collect=True,reason='pilot.stand_unavailable'))
            need(st.get('source')==c['source'] and st.get('active') is not None,'pilot.source_not_bootstrapped')
            need(all(type(v) is int and v>0 for v in (a.delivery_horizon_seconds,a.clock_skew_seconds,a.min_completed_age_seconds,a.max_tombstones)) and a.clock_skew_seconds<a.delivery_horizon_seconds,'pilot.v2_policy')
            policy={'format':'ares.runtime.delivery-horizon/2','retirement':{'format':'ares.runtime.retirement/1','scope':st['scope'],'source':st['source'],'operator_id':st['operator_id'],'min_completed_age_seconds':a.min_completed_age_seconds,'max_tombstones':a.max_tombstones,'output_disposition':'discard_unexported_complete'},'delivery_horizon_seconds':a.delivery_horizon_seconds,'clock_skew_seconds':a.clock_skew_seconds}
            # No shell interpolation/credentials: bounded closed identity policy,
            # written as a private container-owned temporary file, exact digest.
            helper="import hashlib,os,pathlib,sys,tempfile; from ares_core.stand_delivery_horizon import main; t=tempfile.TemporaryDirectory(); p=pathlib.Path(t.name)/'policy.json'; b=sys.argv[1].encode('ascii'); f=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); os.close(f); p.write_bytes(b); raise SystemExit(main(['--root','/var/lib/ares','--policy',str(p),'--policy-sha256',hashlib.sha256(b).hexdigest(),'--approve-v2-expiring-delivery-horizon','--approve-discard-unexported-complete']))"
            compose('run','--rm','--no-deps','--pull','never','-T','--entrypoint','python','operator','-c',helper,json_bytes(policy).decode('ascii'),reason='pilot.v2_activation_failed')
            print('V2 horizon activated. Start remains explicit.');return 0
        if a.action == 'start':
            # Do not let Compose create a new empty volume for an operator identity.
            existing_volume()
            st = strict_json(control_script('stand-pg-control.py','readiness',root,env)) if a.pg_control_profile else strict_json(operator('status'))
            need(st.get('source') == c['source'] and st.get('active') is not None,
                 'pilot.source_not_bootstrapped')
            need((st.get('format')=='ares.local.stand/3.0.0')==a.delivery_v2 and (not a.delivery_v2 or st['runtime'].get('delivery_horizon',{}).get('configured') is True),'pilot.delivery_version_mismatch')
            cap = st['capacity']
            need(c['batch_rows'] <= cap['max_batch'] and c['frame_bytes'] <= cap['max_input_bytes'],
                 'pilot.stand_policy_mismatch')
            if live is not None:
                if a.pg_control_profile:
                    pg_origin=st['origin']
                    need(pg_origin.get('active') is True and pg_origin.get('source')==c['source'] and pg_origin.get('policy_digest')==live['policy_digest']
                         and pg_origin.get('generation_id')==live['generation_id'] and pg_origin.get('collector_config_sha256')==config_sha,'pilot.live_origin_policy_mismatch')
                else:need(origin_status().get('active') is True,'pilot.live_origin_policy_inactive')
                live_container(project,env,compose)
            diagnostics = a.ci_synthetic_startup_diagnostics
            need(not a.control_profile or not diagnostics,'pilot.control_profile_no_ci_diagnostics')
            need(disk is None or not diagnostics,'pilot.disk_no_diagnostic_logging')
            need(live is None or not diagnostics,'pilot.live_origin_no_diagnostic_logging')
            if diagnostics:
                # The actual CI creates a fresh synthetic stand and sends no
                # input before successful startup. Never alter logging of an
                # existing production or even existing Vector container.
                need(os.getenv('GITHUB_ACTIONS') == 'true' and c['source'] == 'synthetic.audit'
                     and c['listen'] == '127.0.0.1' and st['runtime']['accepted'] == 0
                     and not compose('ps','-a','-q','vector',collect=True).strip(),
                     'pilot.ci_diagnostics_requires_fresh_synthetic_stand')
            # Identical production Compose configuration to installation.
            # The CI-only logging overlay is irrelevant to Vector config validation;
            # never let it alter the one-shot validation container.
            compose(*validate, reason='pilot.vector_validate', ci_diagnostic=diagnostics)
            up = ('up', '--pull', 'never', '--no-build', '--detach', '--wait', '--wait-timeout', '180')
            # Keep a pre-existing NATS process running (no implicit recreate).
            if a.control_profile and not a.pg_control_profile:control_script('stand-k01.py','start',root,env)
            compose(*up, '--no-recreate', 'nats')
            compose(*up, '--no-recreate', 'snapshot-anchor')
            compose(*up, *(['--no-recreate'] if a.control_profile or live is not None else []), 'dashboard', 'ingress')
            if live is not None:live_container(project,env,compose)
            wait_command(*dashboard('--check'))
            wait_command('exec', '-T', 'ingress', 'python', '-c',
                         'import http.client; c=http.client.HTTPConnection("127.0.0.1",5515,timeout=4); '
                         'c.request("GET","/health"); r=c.getresponse(); assert r.status==200; c.close()')
            if a.control_profile and not a.pg_control_profile:control_script('stand-control.py','start',root,env)
            try:
                if diagnostics:
                    base[base.index('--profile'):base.index('--profile')] = [
                        '-f',str(REPO/'compose.stand-pilot-ci.yaml')]
                    compose('config','--quiet',reason='pilot.ci_overlay_invalid',ci_diagnostic=True)
                compose(*up, *(['--no-recreate'] if disk is not None or live is not None else []), *(['vector'] if a.control_profile else ['worker','vector']), ci_diagnostic=diagnostics)
                if live is not None:live_container(project,env,compose,require=True)
                if disk is not None:disk_container(project,env,compose,require=True)
                vector_ready(compose, env, c)
            except PilotError:
                if diagnostics:
                    try:
                        # Only fresh synthetic Vector logs, pre-input, and only
                        # exact project/service. No container env or credentials.
                        output = compose('logs','--no-color','--tail','30','vector',
                                         collect=True,timeout=10,combine_stderr=True)
                        ci_diagnostic_output(output, password)
                    except PilotError:
                        print('pilot.ci_startup_log_unavailable',file=sys.stderr)
                raise
            print('Services started; dashboard, ingress and published Vector TCP listener verified; '
                  'UDP mapping verified. Use status and authorized synthetic inputs to verify delivery.')
            if c.get('public_vector_ingress'):print('Public Vector TCP/UDP: unauthenticated plaintext; no trusted-origin or external-model authority.')
            if a.pg_control_profile:print('Persistent K01 and PostgreSQL control verified; start PG scanner/worker explicitly.')
            elif a.control_profile:print('Persistent K01/Temporal control verified; live provider '+('configured (separate service)' if service_configured else 'unconfigured')+'.')
            return 0
        if a.action == 'status':
            if disk is not None:
                print(json.dumps(storage_info,sort_keys=True),flush=True)
                try:print(json.dumps(disk_metrics(compose),sort_keys=True),flush=True)
                except PilotError:print(json.dumps({'buffer_mode':'disk','metrics':'unavailable'}),flush=True)
            sys.stdout.buffer.write(compose('ps', '-a', '--format',
                                            '{{.Name}} {{.Service}} {{.State}} {{.Health}}',
                                            *(tuple(x for x in SERVICES if x!='worker') if a.control_profile else SERVICES), *(['live-parser'] if service_configured else []), *(['searxng'] if search is not None else []), collect=True))
            sys.stdout.flush()
            ok=True
            try:
                sys.stdout.buffer.write(operator('observe'))
                sys.stdout.flush()
            except PilotError:
                print('pilot.snapshot_unavailable; retry at quiescent moment.');ok=False
            if a.control_profile:
                try:sys.stdout.buffer.write(control_script('stand-pg-control.py' if a.pg_control_profile else 'stand-control.py','status',root,env));sys.stdout.flush()
                except PilotError:print('pilot.control_snapshot_unavailable');ok=False
            return 0 if ok else 1
        if a.action == 'url':
            sys.stdout.buffer.write(compose(*dashboard('--print-url'), collect=True))
            return 0
        if a.action == 'logs':
            sys.stdout.buffer.write(compose('logs', '--no-color', '--tail', '50',
                                            *(['ingress'] if a.control_profile else ['ingress','worker']), collect=True))
            if a.control_profile:sys.stdout.buffer.write(control_script('stand-pg-control.py' if a.pg_control_profile else 'stand-control.py','logs' if a.pg_control_profile else 'status',root,env));sys.stdout.flush()
            return 0
        if a.action == 'stop':
            compose('stop', *(['--timeout',str(disk['docker_stop_seconds'])] if disk is not None else []), 'vector')
            if service_configured and running('live-parser'):compose('stop','live-parser',timeout=3700)
            if search is not None and running('searxng'):
                search_container(project,env,compose,search,require=True)
                compose('stop','searxng',reason='pilot.search_stop')
            if a.pg_control_profile:
                run([sys.executable,str(REPO/'scripts'/'stand-pg-control.py'),'stop',str(root),'--approve'],env=env,reason='pilot.pg_control_stop',timeout=86500)
                compose('stop','ingress','snapshot-anchor','dashboard')
            elif a.control_profile:
                compose('stop','ingress','snapshot-anchor','dashboard');control_script('stand-control.py','stop',root,env)
            else:compose('stop', 'ingress', 'worker', 'snapshot-anchor', 'dashboard')
            print('Pilot stopped; NATS, K01, Temporal and all named volumes retained.')
            return 0
    except (PilotError, OSError, ValueError, TypeError, KeyError, AttributeError) as e:
        print(str(e) if isinstance(e, PilotError) else 'pilot.failed_closed', file=sys.stderr)
        return 1
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
