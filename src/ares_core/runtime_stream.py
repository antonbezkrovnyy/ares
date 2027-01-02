"""Experimental pin-bound native evaluator stream; no RAW files/network/fallback."""
from __future__ import annotations
from dataclasses import dataclass
from collections import OrderedDict,Counter
import hashlib,math,os,selectors,stat,struct,subprocess,sys,threading,time
from pathlib import Path
from tempfile import TemporaryDirectory
from .contracts import canonical_json,load_json,MAX_WIRE_BYTES
MAX_ROWS=256
OUTCOMES={"complete","unknown_format","ambiguous_parser","parser_error","normalization_error","taxonomy_error"}
class StreamError(RuntimeError):pass
class StreamTransportError(StreamError):pass
class StreamProtocolError(StreamError):pass

def _need(ok,code):
    if not ok:raise StreamProtocolError(code)
def _digest(s):return type(s) is str and len(s)==64 and all(c in '0123456789abcdef' for c in s)
def _binary_sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()

def _verified_binary_fd(binary,expected):
    # Linux fd-based exec prevents replacing the pathname between hashing and
    # launch. The installation/host administrator remains the trust boundary.
    fd=None
    try:
        fd=os.open(binary,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        i=os.fstat(fd)
        _need(stat.S_ISREG(i.st_mode) and bool(i.st_mode&0o111),'runtime.stream_binary')
        h=hashlib.sha256()
        while chunk:=os.read(fd,1024*1024):h.update(chunk)
        _need(h.hexdigest()==expected,'runtime.stream_binary')
        os.lseek(fd,0,os.SEEK_SET)
        _need(Path('/proc/self/fd',str(fd)).is_file(),'runtime.stream_binary')
        return fd
    except (OSError,ValueError,TypeError):
        if fd is not None:os.close(fd)
        raise StreamProtocolError('runtime.stream_binary') from None
    except BaseException:
        if fd is not None:os.close(fd)
        raise
@dataclass(frozen=True)
class StreamPolicy:
    max_cached_bundles:int
    idle_seconds:float
    request_seconds:float
    shutdown_seconds:float
    max_requests_per_child:int
    def __post_init__(self):
        _need(type(self.max_cached_bundles) is int and self.max_cached_bundles>0 and type(self.max_requests_per_child) is int and self.max_requests_per_child>0,'runtime.stream_policy')
        try:valid=all(type(v) in (int,float) and math.isfinite(v) and v>0 for v in (self.idle_seconds,self.request_seconds,self.shutdown_seconds))
        except (OverflowError,TypeError):valid=False
        _need(valid,'runtime.stream_policy')

def _remaining(deadline):
    rem=deadline-time.monotonic()
    if rem<=0:raise StreamTransportError('runtime.stream_timeout')
    return rem

def _ready(fd,event,timeout):
    # Poll/epoll supports descriptors above select() FD_SETSIZE.
    with selectors.DefaultSelector() as selector:
        selector.register(fd,event)
        return bool(selector.select(timeout))

def _write_exact(fd,data,deadline):
    view=memoryview(data)
    while view:
        try:
            if not _ready(fd,selectors.EVENT_WRITE,_remaining(deadline)):raise StreamTransportError('runtime.stream_timeout')
            n=os.write(fd,view)
        except (BlockingIOError,InterruptedError):continue
        except (OSError,ValueError):raise StreamTransportError('runtime.stream_write') from None
        if n<=0:raise StreamTransportError('runtime.stream_write')
        view=view[n:]

def _read_exact(fd,n,deadline):
    result=bytearray()
    while len(result)<n:
        try:
            if not _ready(fd,selectors.EVENT_READ,_remaining(deadline)):raise StreamTransportError('runtime.stream_timeout')
            part=os.read(fd,n-len(result))
        except (BlockingIOError,InterruptedError):continue
        except (OSError,ValueError):raise StreamTransportError('runtime.stream_read') from None
        if not part:raise StreamTransportError('runtime.stream_eof')
        result.extend(part)
    return bytes(result)

def _quiet(fd):
    # Trusted pinned executable must not send unsolicited frames. No hidden stdout buffer.
    try:
        if not _ready(fd,selectors.EVENT_READ,0):return
        data=os.read(fd,1)
    except (BlockingIOError,InterruptedError):return
    except (OSError,ValueError):raise StreamTransportError('runtime.stream_read') from None
    if data:raise StreamProtocolError('runtime.stream_unsolicited')
    raise StreamTransportError('runtime.stream_eof')

class _Child:
    def __init__(self,binary,binary_sha256,pin,artifact_bytes,policy):
        self.policy=policy;self.requests=0;self.last_used=time.monotonic();self.proc=None
        self.tmp=TemporaryDirectory(prefix='ares-stream-bundle-') # owner-private 0700, only IR artifact
        try:
            path=Path(self.tmp.name)/'bundle.json'
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as f:f.write(artifact_bytes)
            fd=_verified_binary_fd(binary,binary_sha256)
            try:
                self.proc=subprocess.Popen([str(binary),'evaluate-stream',str(path),pin['bundle_id'],pin['artifact_digest']],
                    executable=f'/proc/self/fd/{fd}',pass_fds=(fd,),stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,bufsize=0,close_fds=True,
                    env={'PATH':os.defpath,'LANG':'C.UTF-8','LC_ALL':'C.UTF-8'})
            finally:os.close(fd)
            self.infd=self.proc.stdin.fileno();self.outfd=self.proc.stdout.fileno()
            os.set_blocking(self.infd,False);os.set_blocking(self.outfd,False)
        except StreamProtocolError:
            self.close(graceful=False)
            raise
        except Exception:
            self.close(graceful=False)
            raise StreamTransportError('runtime.stream_start') from None
    def request(self,payload,rows,deadline):
        self.requests+=1
        _remaining(deadline);_quiet(self.outfd)
        _write_exact(self.infd,struct.pack('!I',len(payload)),deadline)
        _write_exact(self.infd,payload,deadline)
        header=_read_exact(self.outfd,4,deadline);n=struct.unpack('!I',header)[0]
        _need(0<n<=MAX_WIRE_BYTES,'runtime.stream_frame_length')
        body=_read_exact(self.outfd,n,deadline)
        try:value=load_json(body)
        except (ValueError,TypeError):raise StreamProtocolError('runtime.stream_response_json') from None
        if type(value) is dict and set(value)=={'error'}:raise StreamProtocolError('runtime.stream_native_error')
        _need(type(value) is list and len(value)==rows,'runtime.stream_response_shape')
        _need(all(type(r) is dict and set(r)=={'outcome','matched_parsers','diagnostics','event'}
                  and type(r['outcome']) is str and r['outcome'] in OUTCOMES and type(r['matched_parsers']) is list
                  and type(r['diagnostics']) is list and all(type(d) is str for d in r['diagnostics'])
                  and (type(r['event']) is dict if r['outcome']=='complete' else r['event'] is None)
                  for r in value),'runtime.stream_response_shape')
        _quiet(self.outfd);self.last_used=time.monotonic();return value
    def close(self,*,graceful):
        proc=self.proc
        try:
            if proc is not None:
                if proc.stdin is not None:
                    try:proc.stdin.close()
                    except OSError:pass
                if not graceful and proc.poll() is None:
                    try:proc.kill()
                    except ProcessLookupError:pass
                try:proc.wait(timeout=self.policy.shutdown_seconds)
                except subprocess.TimeoutExpired:
                    try:proc.kill()
                    except ProcessLookupError:pass
                    try:proc.wait(timeout=self.policy.shutdown_seconds)
                    except subprocess.TimeoutExpired:raise StreamTransportError('runtime.stream_shutdown_uncertain') from None
        except OSError:raise StreamTransportError('runtime.stream_shutdown_uncertain') from None
        finally:
            if proc is not None and proc.stdout is not None:
                try:proc.stdout.close()
                except OSError:pass
            self.tmp.cleanup();self.proc=None

class StreamPool:
    """One single-owner daemon cache. Exact pin + bytes; no DB/session or RAW retention."""
    def __init__(self,binary,binary_sha256,policy):
        _need(sys.platform.startswith('linux') and isinstance(policy,StreamPolicy) and _digest(binary_sha256),'runtime.stream_policy')
        try:self.binary=Path(binary).resolve(strict=True)
        except (OSError,ValueError,TypeError):raise StreamProtocolError('runtime.stream_binary') from None
        self.binary_sha256=binary_sha256;self.policy=policy
        self._check_binary()
        self.owner=threading.get_ident()
        self.children=OrderedDict();self.counts=Counter();self.poisoned=False;self.closed=False
    def _owner(self):
        _need(threading.get_ident()==self.owner,'runtime.stream_owner')
    def _check_binary(self):
        try:
            ok=self.binary.is_file() and os.access(self.binary,os.X_OK) and _binary_sha(self.binary)==self.binary_sha256
        except (OSError,ValueError):ok=False
        _need(ok,'runtime.stream_binary')
    def _discard(self,key,*,graceful,eviction=False):
        item=self.children.pop(key,None)
        if item is None:return
        if eviction:self.counts['evictions']+=1
        item[1].close(graceful=graceful)
    def poison(self):
        self._owner()
        if not self.poisoned:self.counts['protocol_failures']+=1
        self.poisoned=True
        for key in list(self.children):
            try:self._discard(key,graceful=False)
            except Exception:self.counts['shutdown_failures']+=1
    def sweep(self):
        self._owner()
        if self.closed or self.poisoned:return
        at=time.monotonic()
        for key,(_,child) in list(self.children.items()):
            if at-child.last_used>=self.policy.idle_seconds or child.requests>=self.policy.max_requests_per_child:
                try:self._discard(key,graceful=True,eviction=True)
                except StreamError:self.poison();raise
    def evaluate(self,pin,artifact,records):
        self._owner()
        if self.closed or self.poisoned:raise StreamProtocolError('runtime.stream_poisoned')
        deadline=time.monotonic()+self.policy.request_seconds
        key=None
        child=None
        try:
            _need(type(pin) is dict and set(pin)=={'scope','source_id','bundle_id','artifact_digest','runtime_version'} and _digest(pin['bundle_id']) and _digest(pin['artifact_digest']),'runtime.stream_pin')
            _need(type(artifact) is dict and type(artifact.get('manifest')) is dict
                 and all(artifact['manifest'].get(k)==pin[k] for k in ('bundle_id','artifact_digest','runtime_version')),'runtime.stream_pin')
            _need(type(records) is list and len(records)<=MAX_ROWS,'runtime.stream_batch')
            _need(all(type(r) is dict and set(r)=={'scope','source','observation_id','raw'}
                      and r['scope']==pin['scope'] and r['source']==pin['source_id']
                      and type(r['raw']) is str for r in records),'runtime.stream_record_scope')
            try:key=canonical_json(pin);artifact_bytes=canonical_json(artifact);payload=canonical_json(records)
            except (ValueError,TypeError):raise StreamProtocolError('runtime.stream_request_json') from None
            _need(0<len(artifact_bytes)<=MAX_WIRE_BYTES and 0<len(payload)<=MAX_WIRE_BYTES,'runtime.stream_request_bound')
            self.sweep();entry=self.children.get(key)
            if entry is not None:
                _need(entry[0]==artifact_bytes,'runtime.stream_artifact_changed')
                child=entry[1];self.children.move_to_end(key)
            else:
                while len(self.children)>=self.policy.max_cached_bundles:
                    try:self._discard(next(iter(self.children)),graceful=True,eviction=True)
                    except StreamError:self.poison();raise
                _remaining(deadline)
                # Revalidate the executable on every new child. A running
                # child remains pinned to the executable and bundle in memory.
                child=_Child(self.binary,self.binary_sha256,pin,artifact_bytes,self.policy)
                self.children[key]=(artifact_bytes,child);self.counts['starts']+=1
            result=child.request(payload,len(records),deadline)
            for record,row in zip(records,result):
                if row['outcome']=='complete':
                    e=row['event']
                    _need(all(e.get(k)==record[k] for k in ('scope','source','observation_id'))
                          and ('bundle_id' not in e or e['bundle_id']==pin['bundle_id']),
                          'runtime.stream_response_identity')
            self.counts['responses']+=1
            return result
        except StreamProtocolError:
            self.poison();raise
        except StreamTransportError as exc:
            self.counts['transport_failures']+=1
            if str(exc)=='runtime.stream_shutdown_uncertain':
                self.poison();raise
            # A native exit2 is a closed pin/framing/evaluator error rather
            # than a transient killed child. On EOF, bound exit-status wait.
            if child is not None and child.proc is not None:
                code=child.proc.poll()
                if code is None and str(exc) in {'runtime.stream_eof','runtime.stream_write'}:
                    try:
                        code=child.proc.wait(timeout=min(self.policy.shutdown_seconds,max(0,deadline-time.monotonic())))
                    except subprocess.TimeoutExpired:code=None
                if code==2:
                    self.poison();raise StreamProtocolError('runtime.stream_native_exit') from None
            if key is not None:
                try:self._discard(key,graceful=False)
                except StreamError:self.poison();raise
            raise
        except (OSError,ValueError,TypeError,KeyError):
            self.poison();raise StreamProtocolError('runtime.stream_request_failed') from None
    def status(self):
        self._owner()
        return {'configured':True,'poisoned':self.poisoned,'closed':self.closed,'cached_children':len(self.children),'counters':dict(self.counts)}
    def close(self):
        self._owner()
        self.closed=True;failed=False
        for key in list(self.children):
            try:self._discard(key,graceful=not self.poisoned)
            except Exception:failed=True;self.counts['shutdown_failures']+=1
        if failed:raise StreamTransportError('runtime.stream_shutdown_uncertain')
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
