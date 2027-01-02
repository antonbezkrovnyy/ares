"""Private Vector HTTP delivery with real native RuntimeStand, no fake ACK."""
import base64
from contextlib import contextmanager
from dataclasses import replace
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from ares_core.contracts import MAX_WIRE_BYTES, canonical_json
from ares_core.domains import SOURCE, baseline_examples, baseline_record, baseline_rules
from ares_core.f07_pilot import runtime_binary
from ares_core.runtime_stand import RuntimeStand, _DEFAULT
from ares_core.stand_ingress import IngressError, VectorIngress, _body_bound, decode_batch


def uid():return str(uuid4())

def row(raw, id_=None):return {'id':id_ or uid(),'raw_b64':base64.b64encode(raw).decode('ascii')}

def wire(rows):return b''.join(canonical_json(r)+b'\n' for r in rows)


class EnvelopeTests(unittest.TestCase):
    def test_exact_bytes_and_full_closed_envelope(self):
        a=row(b'\xef\xbb\xbf marker \r\n\xff');b=row(b'')
        self.assertEqual(decode_batch(wire([a,b]),2),[(a['id'],b'\xef\xbb\xbf marker \r\n\xff'),(b['id'],b'')])
        self.assertEqual(decode_batch(canonical_json(a),1),[(a['id'],b'\xef\xbb\xbf marker \r\n\xff')])
        self.assertEqual(_body_bound(1,4096),len(wire([row(b'x'*4096)])))
        with self.assertRaisesRegex(IngressError,'batch_wire_bound'):
            _body_bound(MAX_WIRE_BYTES,4096)
        for body in (wire([a,b]),wire([a,a]),wire([{**a,'source':'forbidden'}]),
                     wire([{**a,'raw_b64':'@@@'}]),wire([{**a,'raw_b64':'Zh=='}]),
                     canonical_json(a)+b'\n\n',b'{"id":"x","id":"y","raw_b64":""}'):
            with self.subTest(length=len(body)),self.assertRaises(IngressError):
                decode_batch(body,1 if body==wire([a,b]) else 2)

    def test_nonloopback_and_processing_opt_in(self):
        opts=dict(root=Path('.'),binary=Path('/unused'),source=SOURCE,bind='0.0.0.0',port=0,
                  batch_rows=1,idle_seconds=1,poll_seconds=.1,approved=True)
        with self.assertRaisesRegex(IngressError,'nonloopback_not_approved'):VectorIngress(**opts)
        with self.assertRaisesRegex(IngressError,'local_approval_required'):VectorIngress(**{**opts,'approved':False})


def http(port,body=None,*,path='/v1/events',headers=None):
    conn=HTTPConnection('127.0.0.1',port,timeout=15)
    try:
        if body is None:
            conn.request('GET',path)
        else:
            conn.request('POST',path,body=body,headers={'Content-Type':'application/x-ndjson',**(headers or {})})
        reply=conn.getresponse();return reply.status,json.loads(reply.read())
    finally:conn.close()


@contextmanager
def running(root, *, v2=False):
    p=subprocess.Popen([sys.executable,'-m','ares_core.stand_ingress','--root',str(root),
                        '--runtime',str(runtime_binary()),'--source',SOURCE,'--port','0',
                        '--batch-rows','4','--idle-timeout-seconds','1','--poll-seconds','.05',
                        '--approve-local-processing']+(['--delivery-v2'] if v2 else []),stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    received=bytearray();deadline=time.monotonic()+15;ready=None
    try:
        while time.monotonic()<deadline and ready is None:
            readable,_,_=select.select([p.stdout],[],[],max(0,deadline-time.monotonic()))
            if not readable:break
            chunk=os.read(p.stdout.fileno(),65536)
            if not chunk:break
            received.extend(chunk)
            for line in received.splitlines():
                try:value=json.loads(line)
                except ValueError:continue
                if value.get('status')=='listening':ready=value;break
        if ready is None:raise AssertionError('ingress CLI did not become ready')
        yield ready['port'],received
    finally:
        if p.poll() is None:p.terminate()
        try:out,_=p.communicate(timeout=15)
        except subprocess.TimeoutExpired:p.kill();out,_=p.communicate()
        received.extend(out)
        if p.returncode!=0:raise AssertionError('ingress CLI did not exit cleanly')


def provision(root,policy):
    with RuntimeStand.create(root,SOURCE,policy=policy,runtime_binary=runtime_binary()) as stand:
        examples=[{**e,'scope':stand.scope,'observation_id':uid()} for e in baseline_examples()]
        pin=stand.admit_native(baseline_rules(),examples)
        stand.activate_native(pin['bundle_id'],None,uid())


class Crash(BaseException):
    pass


@unittest.skipUnless(runtime_binary(),'build actual Rust Runtime')
class NativeHTTPTests(unittest.TestCase):
    def test_real_native_commit_invalid_encoding_and_retry_across_restart(self):
        with TemporaryDirectory() as td:
            root=Path(td)/'stand';provision(root,_DEFAULT)
            secret=b'OWNER_PRIVATE_UNKNOWN_SYNTHETIC_ABC \r'
            records=[row(baseline_record().encode()),row(secret),row(b'\xff')];payload=wire(records)
            with running(root) as (port,logs):
                self.assertEqual(http(port,path='/health'),(200,{'status':'listening'}))
                # Short operator lock isn't held waiting for a network request.
                with RuntimeStand.open(root,runtime_binary=runtime_binary()) as stand:
                    status,reply=http(port,payload)
                    self.assertEqual((status,reply['reason']),(503,'stand.busy'))
                    self.assertEqual(stand.status()['runtime']['accepted'],0)
                status,reply=http(port,payload)
                self.assertEqual(status,200);self.assertTrue(reply['all_durable'])
                self.assertEqual((reply['new'],reply['duplicates'],reply['durable_accepted']),(3,0,3))
                self.assertEqual(reply['outcomes'],{'complete':1,'unknown_format':1,'invalid':1})
                # Whole-body validation before intake: a valid first row plus
                # a foreign source field cannot produce a partial observation.
                extras=wire([row(b'valid-looking'),{**row(b'bad'),'scope':{'x':'evil'}}])
                self.assertEqual(http(port,extras)[0],400)
                self.assertEqual(http(port,payload,headers={'Content-Type':'text/plain'})[0],400)
                self.assertEqual(http(port,b'',headers={'Content-Length':'999999999'})[0],413)
                self.assertEqual(http(port,wire([row(b'changed',records[0]['id'])]))[0],409)
                with RuntimeStand.open(root,runtime_binary=runtime_binary()) as stand:
                    report=stand.status()['runtime'];self.assertEqual(report['accepted'],3)
                    self.assertEqual(report['retained_count'],1)
                    self.assertEqual(report['availability']['rejected_encoding'],1)
                    retained=stand.flow.db.execute('SELECT raw FROM obs WHERE raw IS NOT NULL').fetchall()
                    self.assertEqual([x[0] for x in retained],[secret])
                    self.assertEqual(len(stand.collect()),2)
                status,reply=http(port,payload)
                self.assertEqual((status,reply['new'],reply['duplicates']),(200,0,3))
            self.assertNotIn(secret,logs)
            with running(root) as (port,logs):
                status,reply=http(port,payload)
                self.assertEqual((status,reply['new'],reply['duplicates']),(200,0,3))
                with RuntimeStand.open(root,runtime_binary=runtime_binary()) as stand:
                    report=stand.status()['runtime'];self.assertEqual(report['accepted'],3)
                    self.assertEqual(report['duplicate_deliveries'],6)
            self.assertNotIn(secret,logs)

    def test_metadata_capacity_partial_batch_retry_does_not_duplicate(self):
        with TemporaryDirectory() as td:
            root=Path(td)/'stand';provision(root,replace(_DEFAULT,max_observations=1))
            payload=wire([row(baseline_record().encode()),row(baseline_record().encode())])
            with running(root) as (port,logs):
                code,r=http(port,payload)
                self.assertEqual((code,r['reason'],r['durable_accepted'],r['new'],r['all_durable']),
                                 (429,'storage.metadata_limit',1,1,False))
                code,r=http(port,payload)
                self.assertEqual((code,r['durable_accepted'],r['new'],r['duplicates']),(429,1,0,1))
                with RuntimeStand.open(root,runtime_binary=runtime_binary()) as stand:
                    report=stand.status()['runtime'];self.assertEqual(report['accepted'],1)
                    self.assertEqual(report['duplicate_deliveries'],1)
            self.assertIn(b'storage.metadata_limit',logs)

    def test_transport_retry_cannot_resume_owner_replay(self):
        with TemporaryDirectory() as td:
            root=Path(td)/'stand';provision(root,_DEFAULT)
            event=row(b'unknown-operator-replay')
            with RuntimeStand.open(root,runtime_binary=runtime_binary()) as stand:
                result=stand.ingest_bytes(event['id'],0,b'unknown-operator-replay')
                observation=result['observation_id']
                with patch.object(stand.flow,'evaluator',side_effect=Crash):
                    with self.assertRaises(Crash):stand.flow.replay(stand.scope,observation,uid())
                self.assertEqual((stand.observation(observation)['outcome'],stand.observation(observation)['attempt']),('received',2))
            with running(root) as (port,_):
                code,r=http(port,wire([event]))
                self.assertEqual((code,r['duplicates'],r['outcomes']),(200,1,{'received':1}))
            with RuntimeStand.open(root,runtime_binary=runtime_binary()) as stand:
                self.assertEqual((stand.observation(observation)['outcome'],stand.observation(observation)['attempt']),('received',2))

    def test_truncated_body_times_out_without_intake_and_recovers(self):
        with TemporaryDirectory() as td:
            root=Path(td)/'stand';provision(root,_DEFAULT)
            with running(root) as (port,logs):
                with socket.create_connection(('127.0.0.1',port),timeout=5) as conn:
                    conn.sendall(b'POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-ndjson\r\nContent-Length: 80\r\n\r\n{')
                    receipt=conn.recv(1024)
                    self.assertIn(b'408',receipt)
                with RuntimeStand.open(root,runtime_binary=runtime_binary()) as stand:
                    self.assertEqual(stand.status()['runtime']['accepted'],0)
                self.assertEqual(http(port,wire([row(baseline_record().encode())]))[0],200)


if __name__=='__main__':unittest.main()
