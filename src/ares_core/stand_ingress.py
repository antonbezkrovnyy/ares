"""Private Vector HTTP-to-F07 runtime delivery adapter; not a syslog receiver.

Each Vector-assigned event UUID is a stable F07 upload ID (position zero).
Only an all-committed batch gets HTTP 200; partial commits are retry-safe.
Source/scope is the owner-local initialized stand, not supplied by the sender.
Intake attaches only existing F07 journals; V2 retirement has a short owner lock.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import math
import os
from pathlib import Path
import signal
import threading
import time

from .contracts import MAX_WIRE_BYTES, canonical_json, load_json, validate_id
from .domains.rules import token
from .f07_pilot import runtime_binary
from .runtime_flow import FlowError
from .runtime_stand import StandError, HORIZON_FORMAT, _owned_file, _private_dir
from .runtime_ingress_stand import RuntimeIngressStand
from . import runtime_live_origin as live_origin
from . import runtime_delivery_horizon as horizon


class IngressError(ValueError):
    """Closed, adapter-owned error codes only."""


def require(ok, code):
    if not ok:
        raise IngressError(code)


def _body_bound(batch_rows, frame_bytes, *, v2=False):
    # Compact Vector NDJSON, exact UUID and standard padded base64 overhead.
    sample={'id':'00000000-0000-4000-8000-000000000000','raw_b64':''}
    if v2:sample['received_at_ms']=horizon.MAX_MS
    envelope=len(canonical_json(sample))+1
    bound=batch_rows*(envelope+4*((frame_bytes+2)//3))
    require(bound<=MAX_WIRE_BYTES,'ingress.batch_wire_bound')
    return bound


def decode_batch(body, batch_rows, *, v2=False):
    """Validate complete closed envelope before any state mutation."""
    lines=body.split(b'\n',batch_rows)
    if lines[-1]==b'':
        lines.pop()
    require(1<=len(lines)<=batch_rows and all(lines),'ingress.batch_shape')
    seen=set();rows=[]
    for line in lines:
        try:
            item=load_json(line)
            require(type(item) is dict and set(item)==({'id','raw_b64','received_at_ms'} if v2 else {'id','raw_b64'}),'ingress.event_shape')
            id_=validate_id(item['id']);encoded=item['raw_b64']
            require(type(encoded) is str and id_ not in seen,'ingress.event_shape')
            rb=base64.b64decode(encoded,validate=True)
            require(base64.b64encode(rb).decode('ascii')==encoded,'ingress.event_base64')
            if v2:horizon.validate_stamp(id_,item['received_at_ms'])
        except (ValueError,TypeError,binascii.Error):
            raise IngressError('ingress.event_shape') from None
        seen.add(id_);rows.append((id_,rb,item['received_at_ms']) if v2 else (id_,rb))
    return rows


@contextmanager
def exclusive_ingress(root):
    """Daemon lifetime lease; owner delivery-format upgrades must also take it."""
    import fcntl
    root=_private_dir(Path(root))
    try:
        fd=_owned_file(root/'.ingress.lock',create=True)
    except FileExistsError:
        fd=_owned_file(root/'.ingress.lock')
    try:
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            raise IngressError('ingress.already_running') from None
        yield
    finally:
        os.close(fd)


def _identity(stand):
    return stand.ingress_identity


class VectorIngress:
    def __init__(self,root,*,binary,source,bind,port,batch_rows,idle_seconds,poll_seconds,approved,allow_nonloopback=False,stop=None,emit=None,v2=False,live_origin_policy_digest=None,collector_config_sha256=None):
        require(approved is True and token(source),'ingress.local_approval_required')
        try:
            addr=ipaddress.IPv4Address(bind)
        except (ValueError,TypeError):
            raise IngressError('ingress.bind_ipv4_required') from None
        require(addr.is_loopback or allow_nonloopback is True,'ingress.nonloopback_not_approved')
        require(type(port) is int and 0<=port<=65535,'ingress.port')
        require(type(batch_rows) is int and batch_rows>=1,'ingress.batch_rows')
        require(all(type(v) in (int,float) and math.isfinite(v) and v>0 for v in (idle_seconds,poll_seconds)),'ingress.time_policy')
        require(poll_seconds<=idle_seconds,'ingress.time_policy')
        self.root=Path(root);self.binary=binary;self.source=source
        self.bind=str(addr);self.port=port;self.batch_rows=batch_rows
        self.idle=idle_seconds;self.poll=poll_seconds
        self.stop=stop if stop is not None else threading.Event()
        self.emit=emit if emit is not None else lambda row:print(canonical_json(row).decode(),flush=True)
        self.counts=Counter();self.outcomes=Counter();self.pinned=None
        self.frame_bytes=None;self.max_body=None
        require((live_origin_policy_digest is None)==(collector_config_sha256 is None)
                and (live_origin_policy_digest is None or v2 and live_origin.digest(live_origin_policy_digest)
                     and live_origin.digest(collector_config_sha256)),'live_origin.binding_required')
        self.live_policy_digest=live_origin_policy_digest;self.collector_config_sha256=collector_config_sha256
        self.live_context=None
        self.last_pause=None;self.v2=v2;self.horizon_policy=None;self.clock_anchor=None;self.stream_pool=None
        self.pg_idle_maintenance=False;self.last_maintenance=time.monotonic()

    def report(self,state,**extra):
        # Process-lifetime transport counters only. No raw, IDs, peer or body.
        report={'format':'ares.local.vector-ingress/1','status':state,
                'external_model_calls':0,'counters':dict(self.counts),
                'outcomes':dict(self.outcomes),**extra}
        if self.stream_pool is not None:report['runtime_stream_pool']=self.stream_pool.status()
        self.emit(report)

    def preflight(self):
        while not self.stop.is_set():
            try:
                with RuntimeIngressStand.open(self.root,runtime_binary=self.binary,busy_timeout_seconds=self.poll) as stand:
                    require(stand.source==self.source,'ingress.source_mismatch')
                    require(self.batch_rows<=stand.policy.max_batch,'ingress.batch_rows')
                    require(stand.active_pin() is not None,'ingress.source_not_bootstrapped')
                    self.pinned=_identity(stand);self.frame_bytes=stand.policy.max_input_bytes
                    require((stand.format==HORIZON_FORMAT)==self.v2,'ingress.delivery_version')
                    if self.v2:
                        self.horizon_policy=horizon.policy_for(stand.flow.db,canonical_json(stand.scope),stand.source)
                        require(self.horizon_policy is not None,'ingress.horizon_not_configured')
                        self.clock_anchor=(time.time(),time.monotonic())
                        self.pg_idle_maintenance=os.path.lexists(self.root/'postgres-control.json')
                    try:self.live_context=live_origin.bind(stand.flow,stand.scope,stand.source,stand.operator_id,
                        self.live_policy_digest,self.collector_config_sha256)
                    except live_origin.OriginError as exc:raise IngressError(str(exc)) from None
                    self.max_body=_body_bound(self.batch_rows,self.frame_bytes,v2=self.v2)
                    self.stream_pool=stand.detach_stream_pool()
                    return True
            except StandError as exc:
                if str(exc)!='stand.busy':
                    raise IngressError('ingress.stand_preflight_failed') from None
                self.stop.wait(self.poll)
        return False

    def _clock_ok(self):
        """Live daemon wall/monotonic jump check. Restart uses durable highwater."""
        wall,mono=time.time(),time.monotonic();old_wall,old_mono=self.clock_anchor
        if abs((wall-old_wall)-(mono-old_mono))>self.horizon_policy.clock_skew_seconds:return False
        self.clock_anchor=(wall,mono);return True

    def _idle_maintenance(self):
        """Same synchronous owner thread; no second SQLite writer/PG access."""
        if not self.pg_idle_maintenance or self.stop.is_set() or time.monotonic()-self.last_maintenance<1:return
        self.last_maintenance=time.monotonic()
        try:
            with RuntimeIngressStand.open(self.root,runtime_binary=self.binary,busy_timeout_seconds=self.poll,stream_pool=self.stream_pool) as stand:
                require(_identity(stand)==self.pinned and self.horizon_policy==stand.horizon_policy,'ingress.stand_identity_changed')
                if not self._clock_ok():
                    self.counts['maintenance_clock_blocked']+=1;return
                result=stand.maintain_horizon(self.horizon_policy,limit=stand.policy.max_batch)
                if result.get('maintenance_deferred_owner_busy'):self.counts['maintenance_deferred_owner_busy']+=1
                elif result.get('blocked_reason'):self.counts['maintenance_blocked']+=1
                else:self.counts['idle_maintenance_ticks']+=1
        except StandError as exc:
            self.counts['maintenance_deferred_owner_busy' if str(exc)=='stand.busy' else 'maintenance_blocked']+=1
        except (ValueError,TypeError,KeyError,AttributeError,OSError):
            self.counts['maintenance_blocked']+=1

    def deliver(self,rows):
        """Durable F07 acceptance, not atomic batch, not output/model success."""
        n=new=duplicates=uncertain=stale=0;outcomes=Counter();code=200;reason='all_committed'
        self.counts['batches_received']+=1
        try:
            with RuntimeIngressStand.open(self.root,runtime_binary=self.binary,busy_timeout_seconds=self.poll,
                                          stream_pool=self.stream_pool) as stand:
                require(_identity(stand)==self.pinned,'ingress.stand_identity_changed')
                require((stand.format==HORIZON_FORMAT)==self.v2,'ingress.delivery_version')
                if self.v2:
                    require(self.horizon_policy==horizon.policy_for(stand.flow.db,canonical_json(stand.scope),stand.source),'ingress.horizon_policy_changed')
                    if self._clock_ok():
                        maintenance=stand.maintain_horizon(self.horizon_policy,limit=stand.policy.max_batch)
                        self.last_maintenance=time.monotonic()
                        if maintenance.get('maintenance_deferred_owner_busy'):
                            self.counts['maintenance_deferred_owner_busy']+=1
                        if maintenance.get('blocked_reason') in ('delivery.clock_regression','delivery.clock_step','retirement.projection_journal_present'):
                            code=503;reason=maintenance['blocked_reason']
                    else:code=503;reason='delivery.clock_step'
                for item in rows:
                    if code!=200:break
                    event_id,raw=item[:2]
                    if self.stop.is_set():
                        code=503;reason='ingress.stopping';break
                    try:
                        if self.v2 and not self._clock_ok():
                            code=503;reason='delivery.clock_step';break
                        result=stand.ingest_bytes(event_id,0,raw,delivery_time_ms=item[2] if self.v2 else None,live_context=self.live_context)
                    except FlowError as exc:
                        if str(exc) in ('live_origin.binding_required','live_origin.binding_mismatch','live_origin.policy_inactive'):
                            code=503;reason=str(exc);break
                        if str(exc)=='delivery_identity_conflict':
                            code=409;reason='ingress.delivery_identity_conflict';break
                        # An unexpected error may be after the durable intake.
                        uncertain+=1;code=503;reason='runtime.stream_quarantined' if str(exc)=='runtime.stream_quarantined' else 'ingress.intake_uncertain';break
                    except Exception:
                        uncertain+=1;code=503;reason='ingress.intake_uncertain';break
                    if not result['ack']:
                        if self.v2 and result.get('terminal') is True and result['outcome']=='stale_rejected':
                            stale+=1;outcomes['stale_rejected']+=1;continue
                        require(result['outcome']=='backpressure','ingress.intake_refused')
                        if result.get('reason') in ('delivery.clock_regression','delivery.clock_future','delivery.clock_step','runtime.stream_quarantined'):
                            code=503;reason=result['reason'];break
                        code=429;reason=('storage.metadata_limit' if result.get('reason')=='storage.metadata_limit' else 'runtime.raw_backpressure');break
                    n+=1;duplicates+=int(result['duplicate']);new+=int(not result['duplicate'])
                    outcomes[result['outcome']]+=1
        except StandError as exc:
            code=503;reason='stand.busy' if str(exc)=='stand.busy' else 'ingress.stand_unavailable'
        except Exception:
            code=503;reason='ingress.stand_unavailable'
        require(code!=200 or n+stale==len(rows),'ingress.incomplete_ack')
        if self.v2:
            self.counts['stale_rejected_delivery_attempts']+=stale
            if code==200:reason='all_settled'
        self.counts['durable_accepted_deliveries']+=n
        self.counts['durable_new_observations']+=new
        self.counts['durable_duplicate_deliveries']+=duplicates
        self.counts['uncertain_current_rows']+=uncertain
        self.outcomes.update(outcomes)
        if code==200:
            self.counts['batches_acknowledged']+=1
            if self.last_pause is not None:
                self.report('resumed');self.last_pause=None
        elif reason!=self.last_pause:
            self.report('backpressure' if code in (429,503) else 'conflict',reason=reason)
            self.last_pause=reason
        # A non-2xx reply may follow partial commits. Retry the original batch
        # with stable UUIDs; do not infer missing rows from non-2xx.
        report={'status':'accepted' if code==200 else 'not_fully_acknowledged',
                     'reason':reason,'rows':len(rows),'durable_accepted':n,'new':new,
                     'duplicates':duplicates,'uncertain':uncertain,'outcomes':dict(outcomes),
                     'all_durable':code==200}
        if self.v2:
            report.pop('all_durable');report.update(status='settled' if code==200 else 'not_fully_settled',stale_rejected=stale,all_settled=code==200)
        return code,report

    def serve(self):
        with exclusive_ingress(self.root):
            try:
                if not self.preflight():return
                with _HTTPServer((self.bind,self.port),_Handler) as server:
                    server.ingress=self;server.timeout=self.poll
                    self.report('listening',port=server.server_port,frame_bytes=self.frame_bytes,
                                batch_rows=self.batch_rows,max_body_bytes=self.max_body)
                    while not self.stop.is_set():
                        server.handle_request()
                        self._idle_maintenance()
                        if self.stream_pool is not None:self.stream_pool.sweep()
                self.report('stopped')
            finally:
                if self.stream_pool is not None:self.stream_pool.close();self.stream_pool=None


class _HTTPServer(HTTPServer):
    # Deliberately synchronous: one request owner; internal Vector concurrency=1.
    allow_reuse_address=True

    def handle_error(self,request,client_address):
        # Never let stdlib traceback expose request path/body/peer details.
        self.ingress.counts['transport_failures']+=1


class _Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    server_version='ARES-ingress';sys_version=''

    def setup(self):
        self.request.settimeout(self.server.ingress.idle)
        super().setup()

    def log_message(self,*_):
        pass

    def _reply(self,code,body):
        data=canonical_json(body)
        self.close_connection=True
        self.send_response(code)
        self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','no-store')
        self.send_header('Connection','close')
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        if self.command!='HEAD':
            self.wfile.write(data)

    def send_error(self,code,*_,**__):
        # Stdlib parse errors/method names may otherwise echo arbitrary input.
        self._reply(code,{'status':'rejected','reason':'ingress.http_request'})

    def handle_expect_100(self):
        self._reply(417,{'status':'rejected','reason':'ingress.expect_unsupported'})
        return False

    def do_GET(self):
        if self.path=='/health':
            self._reply(200,{'status':'listening'})
        else:
            self._reply(404,{'status':'rejected','reason':'ingress.route'})

    do_HEAD=do_GET

    def do_POST(self):
        ingress=self.server.ingress
        if self.path!=('/v2/events' if ingress.v2 else '/v1/events'):
            self._reply(404,{'status':'rejected','reason':'ingress.route'});return
        lengths=self.headers.get_all('Content-Length',[])
        types=self.headers.get_all('Content-Type',[])
        encodings=self.headers.get_all('Content-Encoding',[])
        if (len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0])>16 or
            types!=['application/x-ndjson'] or encodings not in ([],['identity']) or self.headers.get_all('Transfer-Encoding',[])):
            self._reply(400,{'status':'rejected','reason':'ingress.http_envelope'});return
        size=int(lengths[0])
        if not 0<size<=ingress.max_body:
            self._reply(413,{'status':'rejected','reason':'ingress.body_bound'});return
        # Bounded total body deadline (not per-chunk idle timeout alone).
        body=bytearray();deadline=time.monotonic()+ingress.idle
        try:
            while len(body)<size:
                remaining=deadline-time.monotonic()
                if remaining<=0 or ingress.stop.is_set():
                    raise TimeoutError
                self.connection.settimeout(remaining)
                piece=self.rfile.read1(min(size-len(body),65536))
                if not piece:
                    raise TimeoutError
                body.extend(piece)
        except (OSError,ValueError):
            self._reply(408,{'status':'rejected','reason':'ingress.body_incomplete'});return
        self.connection.settimeout(ingress.idle)
        try:
            rows=decode_batch(bytes(body),ingress.batch_rows,v2=ingress.v2)
        except IngressError as exc:
            ingress.counts['malformed_batches']+=1
            self._reply(400,{'status':'rejected','reason':str(exc)});return
        code,report=ingress.deliver(rows)
        self._reply(code,report)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument('--root',required=True,type=Path)
    p.add_argument('--runtime',type=Path)
    p.add_argument('--source',required=True)
    p.add_argument('--bind',default='127.0.0.1')
    p.add_argument('--port',required=True,type=int)
    p.add_argument('--batch-rows',required=True,type=int)
    p.add_argument('--idle-timeout-seconds',required=True,type=float)
    p.add_argument('--poll-seconds',default=.2,type=float)
    p.add_argument('--approve-local-processing',required=True,action='store_true')
    p.add_argument('--allow-nonloopback',action='store_true')
    p.add_argument('--delivery-v2',action='store_true')
    p.add_argument('--live-origin-policy-digest')
    p.add_argument('--collector-config-sha256')
    a=p.parse_args(argv);stop=threading.Event();server=None
    def halt(*_):stop.set()
    signal.signal(signal.SIGTERM,halt);signal.signal(signal.SIGINT,halt)
    try:
        binary=runtime_binary(a.runtime)
        require(binary is not None,'ingress.rust_required')
        server=VectorIngress(a.root,binary=binary,source=a.source,bind=a.bind,port=a.port,
                             batch_rows=a.batch_rows,idle_seconds=a.idle_timeout_seconds,poll_seconds=a.poll_seconds,
                             approved=a.approve_local_processing,allow_nonloopback=a.allow_nonloopback,stop=stop,v2=a.delivery_v2,live_origin_policy_digest=a.live_origin_policy_digest,collector_config_sha256=a.collector_config_sha256)
        server.serve();return 0
    except IngressError as exc:
        reason=str(exc)
    except Exception:
        reason='ingress.failed_closed'
    if server is None:
        print(canonical_json({'status':'failed','reason':reason}).decode(),flush=True)
    else:
        server.report('failed',reason=reason)
    return 1


if __name__=='__main__':
    raise SystemExit(main())
