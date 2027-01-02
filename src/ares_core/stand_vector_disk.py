"""Private disk-buffer diagnostics (metadata only, no event file contents)."""
import argparse,http.client,json,math,os,re,stat,sys
from pathlib import Path
ROOT=Path('/var/lib/vector')
MIN_DISK=268435488
METRICS_PORT=9598
METRIC_NAMES=('buffer_size_events','buffer_size_bytes','buffer_received_events_total','buffer_sent_events_total','buffer_discarded_events_total','component_discarded_events_total','component_errors_total')
class DiskError(ValueError):pass
def need(ok,reason):
    if not ok:raise DiskError('pilot.disk_'+reason)
def storage(require_headroom=False,marker_only=False):
    binding=os.environ['ARES_PILOT_DISK_BINDING'];max_bytes=int(os.environ['ARES_PILOT_VECTOR_DISK_BYTES']);headroom=int(os.environ['ARES_PILOT_DISK_HEADROOM_BYTES'])
    need(re.fullmatch(r'[a-f0-9]{32}',binding) is not None and max_bytes>=MIN_DISK and headroom>0,'policy')
    st=ROOT.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==st.st_gid==65532 and stat.S_IMODE(st.st_mode)==0o700,'volume_mode')
    fd=os.open(ROOT/'.ares-buffer-binding',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        i=os.fstat(f.fileno());need(stat.S_ISREG(i.st_mode) and i.st_nlink==1 and i.st_uid==i.st_gid==65532 and not i.st_mode&0o077 and f.read(34)==(binding+'\n').encode(),'volume_binding')
    if marker_only:return {'buffer_mode':'disk','volume_binding_verified':True}
    used=0
    def fail(e):raise e
    for folder,dirs,files in os.walk(ROOT,followlinks=False,onerror=fail):
        for name in dirs+files:
            i=(Path(folder)/name).lstat()
            need((stat.S_ISDIR(i.st_mode) or (stat.S_ISREG(i.st_mode) and i.st_nlink==1)) and i.st_uid==i.st_gid==65532,'volume_entry')
            used+=i.st_blocks*512
    fs=os.statvfs(ROOT);free=fs.f_bavail*fs.f_frsize
    enough=free>=headroom+max(0,max_bytes-used)
    need(enough or not require_headroom,'free_space')
    return {'buffer_mode':'disk','configured_max_bytes':max_bytes,'allocated_bytes':used,'filesystem_free_bytes':free,'configured_headroom_bytes':headroom,'headroom_satisfied':enough}
def metrics():
    c=http.client.HTTPConnection('127.0.0.1',METRICS_PORT,timeout=4)
    try:
        c.request('GET','/metrics');r=c.getresponse();need(r.status==200,'metrics_status');b=r.read(2*1024*1024+1);need(len(b)<=2*1024*1024,'metrics_bound')
    finally:c.close()
    result={k:None for k in METRIC_NAMES}
    for line in b.decode('utf-8').splitlines():
        m=re.fullmatch(r'vector_([a-z_]+)\{([^}]*)\}\s+([-+0-9.eE]+)(?:\s+\d+)?',line)
        if m is None or m[1] not in result or not re.search(r'(?:^|,)component_id="local_ares"(?:,|$)',m[2]):continue
        n=float(m[3]);need(math.isfinite(n) and n>=0 and n.is_integer(),'metrics_value')
        result[m[1]]=(result[m[1]] or 0)+int(n)
    return {'buffer_mode':'disk','observed_metrics':result}
def main(argv=None):
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('action',choices=['storage','metrics']);p.add_argument('--require-headroom',action='store_true');p.add_argument('--marker-only',action='store_true');a=p.parse_args(argv)
    try:
        print(json.dumps(storage(a.require_headroom,a.marker_only) if a.action=='storage' else metrics(),sort_keys=True));return 0
    except (OSError,ValueError,TypeError,KeyError) as e:
        print(str(e) if isinstance(e,DiskError) else 'pilot.disk_probe_unavailable',file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
