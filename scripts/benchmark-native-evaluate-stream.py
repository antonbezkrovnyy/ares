#!/usr/bin/env python3
"""Measure a cold subprocess per batch versus one immutable prepared process.

Uses only frozen synthetic repository fixtures; no model, DB, broker or network.
This measures one sequential client on this machine, not production EPS.
"""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import struct
import subprocess
import time

ROOT=Path(__file__).resolve().parents[1]
MAX_FRAME=8*1024*1024


def read_exact(f,n):
    chunks=[]
    while n:
        chunk=f.read(n)
        if not chunk:raise RuntimeError('stream.eof')
        chunks.append(chunk);n-=len(chunk)
    return b''.join(chunks)


def sample(runtime,bundle,body,count):
    cold=[];stream=[]
    expected=None
    start=time.perf_counter()
    for _ in range(count):
        before=time.perf_counter()
        p=subprocess.run([runtime,'evaluate',bundle],input=body,capture_output=True,check=True)
        assert not p.stderr and p.stdout.endswith(b'\n')
        output=p.stdout[:-1]
        if expected is None:expected=output
        assert output==expected
        cold.append(time.perf_counter()-before)
    cold_total=time.perf_counter()-start
    pin=json.loads(bundle.read_bytes())['manifest']
    start=time.perf_counter()
    p=subprocess.Popen([runtime,'evaluate-stream',bundle,pin['bundle_id'],pin['artifact_digest']],
                       stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    assert p.stdin and p.stdout and p.stderr
    try:
        for i in range(count):
            before=time.perf_counter()
            p.stdin.write(struct.pack('>I',len(body))+body);p.stdin.flush()
            length=struct.unpack('>I',read_exact(p.stdout,4))[0]
            assert length<=MAX_FRAME
            output=read_exact(p.stdout,length)
            assert output==expected
            stream.append(time.perf_counter()-before)
        p.stdin.close()
        assert p.wait(timeout=10)==0 and not p.stderr.read()
        total=time.perf_counter()-start
    finally:
        if p.poll() is None:p.kill();p.wait(timeout=10)
    return {'iterations':count,'cold_total_seconds':round(cold_total,6),'stream_total_seconds':round(total,6),
            'cold_median_batch_ms':round(statistics.median(cold)*1000,3),
            'stream_first_batch_ms':round(stream[0]*1000,3),
            'stream_warm_median_batch_ms':round(statistics.median(stream[1:])*1000,3),
            'total_elapsed_ratio':round(cold_total/total,3)}


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False);parser.add_argument('runtime',type=Path)
    parser.add_argument('--iterations',type=int,default=100)
    args=parser.parse_args();assert 2<=args.iterations<=10000
    runtime=args.runtime.resolve();out=[]
    for name in ('baseline','graph'):
        bundle=ROOT/'schemas/f07/fixtures'/f'{name}-bundle.json'
        fixture=json.loads((ROOT/'schemas/f05/fixtures'/f'{name}-examples.json').read_bytes())
        records=[{k:x[k] for k in ('raw','source','scope','observation_id')} for x in fixture]
        for batch in (1,32):
            rows=[records[i%len(records)] for i in range(batch)]
            body=json.dumps(rows,separators=(',',':'),ensure_ascii=False).encode()
            out.append({'fixture':name,'batch_rows':batch,**sample(runtime,bundle,body,args.iterations)})
    print(json.dumps({'binary_sha256':hashlib.sha256(runtime.read_bytes()).hexdigest(),'measurements':out},indent=2))


if __name__=='__main__':main()
