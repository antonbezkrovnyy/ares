#!/usr/bin/env python3
"""Owner-operated Vector + ARES persistent pilot; no implicit approval/activation."""
import argparse
import ipaddress
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TAG = 'timberio/vector:0.64.0-debian'
DIGEST = re.compile(r'timberio/vector@sha256:[a-f0-9]{64}\Z')
IMAGE_ID = re.compile(r'sha256:[a-f0-9]{64}\Z')
SERVICES = ('nats', 'dashboard', 'ingress', 'worker', 'vector')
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
    need(type(c) is dict and set(c) == keys, 'pilot.configuration')
    need(type(c['source']) is str and re.fullmatch(r'[a-z][a-z0-9_.-]{0,95}', c['source']),
         'pilot.source')
    need(type(c['listen']) is str, 'pilot.listen')
    addr = ipaddress.IPv4Address(c['listen'])
    need(str(addr) == c['listen'], 'pilot.listen')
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


def render(c, *, v2=False):
    template = (REPO / ('deploy/vector-pilot-v2.toml' if v2 else 'deploy/vector-pilot.toml')).read_text(encoding='ascii')
    for name, key in NUMERIC.items():
        marker = '${ARES_PILOT_' + name + '}'
        need(marker in template, 'pilot.vector_template')
        template = template.replace(marker, str(c[key]))
    need('${' not in template, 'pilot.vector_template')
    return template.encode('ascii')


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
        combine_stderr=False, ci_failure_password=None):
    try:
        p = subprocess.run(args, env=env, stdout=subprocess.PIPE if collect or ci_failure_password else subprocess.DEVNULL,
                           stderr=subprocess.STDOUT if combine_stderr or ci_failure_password else subprocess.DEVNULL,
                           check=False, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        if ci_failure_password:
            ci_diagnostic_output(e.stdout, ci_failure_password)
        raise PilotError(reason) from None
    if p.returncode and ci_failure_password:
        ci_diagnostic_output(p.stdout, ci_failure_password)
    need(p.returncode == 0, reason)
    return p.stdout if collect else None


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


def parse(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = p.add_subparsers(dest='action', required=True)
    for name in ('configure', 'install', 'activate-horizon', 'start', 'status', 'url', 'logs', 'stop'):
        q = sub.add_parser(name, allow_abbrev=False)
        q.add_argument('installation', type=Path)
        q.add_argument('--delivery-v2',action='store_true',help='select distinct V2 config and private overlay')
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
            q.add_argument('--approve-local-processing', action='store_true')
            for k in ('batch-rows', 'frame-bytes', 'vector-events', 'idle-seconds',
                      'http-timeout-seconds', 'retry-attempts'):
                q.add_argument('--' + k, type=int, required=True)
    return p.parse_args(argv)


def main(argv=None):
    a = parse(argv)
    root = a.installation
    try:
        project, password = installation(root)
        conf, vf = ((root/'pilot-v2.json',root/'pilot-vector-v2.toml') if a.delivery_v2 else (root/'pilot.json',root/'pilot-vector.toml'))
        need(a.action!='activate-horizon' or a.delivery_v2,'pilot.v2_explicit_required')
        if a.action == 'configure':
            c = validated({'source': a.source, 'listen': a.listen, 'port': a.port,
                           'trusted_private_link': a.trusted_private_link, 'batch_rows': a.batch_rows,
                           'frame_bytes': a.frame_bytes, 'vector_events': a.vector_events,
                           'idle_seconds': a.idle_seconds, 'http_timeout_seconds': a.http_timeout_seconds,
                           'retry_attempts': a.retry_attempts,
                           'local_processing_authorized': a.approve_local_processing})
            write_once(conf, json_bytes(c))
            write_once(vf, render(c,v2=a.delivery_v2), mode=0o444)
            print('Pilot configuration saved; install/start are explicit.')
            return 0
        c = validated(strict_json(read_file(conf)))
        need(read_file(vf, private=False) == render(c,v2=a.delivery_v2), 'pilot.vector_configuration_changed')
        # Host-only Docker invocation, no provider credentials or ambient Compose overrides.
        allow = {'PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'DOCKER_CONFIG', 'XDG_RUNTIME_DIR'}
        env = {k: v for k, v in os.environ.items() if k in allow}
        engine(env)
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
        def compose(*args, collect=False, reason='pilot.compose_failed', timeout=None,
                    combine_stderr=False, ci_diagnostic=False):
            return run(base + list(args), env=env, collect=collect, reason=reason,
                       timeout=timeout, combine_stderr=combine_stderr,
                       ci_failure_password=password if ci_diagnostic else None)
        def operator(cmd):
            return compose('run', '--rm', '--no-deps', '--pull', 'never', '-T', 'operator',
                           cmd, collect=True, reason='pilot.stand_unavailable')
        def existing_volume():
            volume=project+'_runtime-state'
            for label,wanted in [('com.docker.compose.project',project),('com.docker.compose.volume','runtime-state')]:
                value=run(['docker','volume','inspect',volume,'--format','{{ index .Labels "'+label+'" }}'],env=env,collect=True).decode().strip()
                need(value==wanted,'pilot.runtime_volume')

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
            compose(*validate, reason='pilot.vector_validate')
            print('Images installed; exact Vector configuration validated.')
            return 0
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
            st = strict_json(operator('status'))
            need(st.get('source') == c['source'] and st.get('active') is not None,
                 'pilot.source_not_bootstrapped')
            need((st.get('format')=='ares.local.stand/3.0.0')==a.delivery_v2 and (not a.delivery_v2 or st['runtime'].get('delivery_horizon',{}).get('configured') is True),'pilot.delivery_version_mismatch')
            cap = st['capacity']
            need(c['batch_rows'] <= cap['max_batch'] and c['frame_bytes'] <= cap['max_input_bytes'],
                 'pilot.stand_policy_mismatch')
            diagnostics = a.ci_synthetic_startup_diagnostics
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
            compose(*up, '--no-recreate', 'nats')
            compose(*up, 'dashboard', 'ingress')
            wait_command(*dashboard('--check'))
            wait_command('exec', '-T', 'ingress', 'python', '-c',
                         'import http.client; c=http.client.HTTPConnection("127.0.0.1",5515,timeout=4); '
                         'c.request("GET","/health"); r=c.getresponse(); assert r.status==200; c.close()')
            try:
                if diagnostics:
                    base[base.index('--profile'):base.index('--profile')] = [
                        '-f',str(REPO/'compose.stand-pilot-ci.yaml')]
                    compose('config','--quiet',reason='pilot.ci_overlay_invalid',ci_diagnostic=True)
                compose(*up, 'worker', 'vector', ci_diagnostic=diagnostics)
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
            return 0
        if a.action == 'status':
            sys.stdout.buffer.write(compose('ps', '-a', '--format',
                                            '{{.Name}} {{.Service}} {{.State}} {{.Health}}',
                                            *SERVICES, collect=True))
            sys.stdout.flush()
            try:
                sys.stdout.buffer.write(operator('observe'))
                sys.stdout.flush()
            except PilotError:
                print('pilot.snapshot_unavailable; retry at quiescent moment.')
                return 1
            return 0
        if a.action == 'url':
            sys.stdout.buffer.write(compose(*dashboard('--print-url'), collect=True))
            return 0
        if a.action == 'logs':
            sys.stdout.buffer.write(compose('logs', '--no-color', '--tail', '50',
                                            'ingress', 'worker', collect=True))
            return 0
        if a.action == 'stop':
            compose('stop', 'vector')
            compose('stop', 'ingress', 'worker', 'dashboard')
            print('Pilot stopped; NATS and all named volumes retained.')
            return 0
    except (PilotError, OSError, ValueError, TypeError, KeyError, AttributeError) as e:
        print(str(e) if isinstance(e, PilotError) else 'pilot.failed_closed', file=sys.stderr)
        return 1
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
