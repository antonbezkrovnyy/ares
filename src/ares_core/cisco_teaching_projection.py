"""Owner-local synthetic teaching generation from allowlisted Cisco train shapes.

No original raw values are used as model material. Control/holdout are never
projected. This is not a general redactor, anonymizer or egress authorization.
"""
from __future__ import annotations
import argparse,calendar,hashlib,hmac,ipaddress,os,re,stat
from collections import Counter,defaultdict
from datetime import datetime
from pathlib import Path
from .contracts import canonical_json,content_digest
from .corpus_benchmark import CORPUS,CORPUS_COMMIT,CISCO,group_split,read_corpus

FORMAT='ares.local.cisco-teaching-projection/1'
IP=r'(?:[0-9]{1,3}\.){3}[0-9]{1,3}'
TOKEN=r'[A-Za-z0-9_#.-]{1,128}'
HOST=r'[A-Za-z0-9_.\-/]{1,128}'
NUM=r'[0-9]{1,16}'
HEX=r'0x(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f])'
HEADER=re.compile(rf'<(?P<pri>[0-9]{{1,3}})>(?P<month>[A-Z][a-z]{{2}})(?P<space> +)(?P<day>[0-9]{{1,2}}) (?P<year>[0-9]{{4}}) (?P<time>[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}})(?: (?P<host>{HOST}) )?: %(?P<vendor>ASA|PIX)-(?P<severity>[456])-(?P<id>106023|106100): (?P<body>.+)',re.ASCII)
HASH=rf'(?: \[(?P<h1>{HEX}), (?P<h2>{HEX})\])?'
TAIL=rf' by access-group "(?P<acl>{TOKEN})"'+HASH
PORTS=re.compile(rf'Deny (?P<protocol>tcp|udp) src (?P<src_zone>{TOKEN}):(?P<src_ip>{IP})/(?P<src_port>{NUM}) dst (?P<dst_zone>{TOKEN}):(?P<dst_ip>{IP})/(?P<dst_port>{NUM})'+TAIL,re.ASCII)
ICMP=re.compile(rf'Deny icmp src (?P<src_zone>{TOKEN}):(?P<src_ip>{IP}) dst (?P<dst_zone>{TOKEN}):(?P<dst_ip>{IP}) \(type (?P<icmp_type>{NUM}), code (?P<icmp_code>{NUM})\)'+TAIL,re.ASCII)
NUMBERED=re.compile(rf'Deny protocol (?P<protocol_number>{NUM}) src (?P<src_zone>{TOKEN}):(?P<src_ip>{IP}) dst (?P<dst_zone>{TOKEN}):(?P<dst_ip>{IP})'+TAIL,re.ASCII)
ACL=re.compile(rf'access-list (?P<acl>{TOKEN}) denied (?P<protocol>tcp|udp) (?P<src_zone>{TOKEN})/(?P<src_ip>{IP})\((?P<src_port>{NUM})\) -> (?P<dst_zone>{TOKEN})/(?P<dst_ip>{IP})\((?P<dst_port>{NUM})\) hit-cnt (?P<hit_count>{NUM}) (?:(?P<first>first hit)|(?P<interval>{NUM})-second interval)'+HASH,re.ASCII)
MONTHS=tuple(calendar.month_abbr[1:])
DOC_NETS=('192.0.2','198.51.100','203.0.113')

class ProjectionError(ValueError):pass

def need(ok,reason):
    if not ok:raise ProjectionError('cisco_projection.'+reason)

def _ip(v):
    try:return str(ipaddress.IPv4Address(v))==v
    except ValueError:return False

def _hostkind(host):
    if host is None:return 'hostless'
    if _ip(host):return 'ip_host'
    if '/' in host:return 'slash_host'
    if re.fullmatch(r'[0-9.]+',host):raise ProjectionError('cisco_projection.unsupported_shape')
    return 'text_host'

def _number(value,maximum):
    need(type(value) is str and value.isascii() and value.isdecimal() and len(value)<=16
         and int(value)<=maximum,'unsupported_shape')

def shape(raw):
    """Private internal full-match classification. No partial/redaction fallback."""
    try:
        need(type(raw) is bytes and 0<len(raw)<=4096 and b'\r' not in raw and b'\n' not in raw,'unsupported_shape')
        text=raw.decode('ascii','strict')
        header=HEADER.fullmatch(text);need(header is not None,'unsupported_shape')
        h=header.groupdict();_number(h['pri'],191)
        need(h['month'] in MONTHS,'unsupported_shape')
        datetime(int(h['year']),MONTHS.index(h['month'])+1,int(h['day']),*map(int,h['time'].split(':')))
        hostkind=_hostkind(h['host'])
        if h['id']=='106023':
            need(h['severity']=='4','unsupported_shape')
            for kind,pattern in (('ports',PORTS),('icmp',ICMP),('numbered',NUMBERED)):
                b=pattern.fullmatch(h['body'])
                if b is not None:break
            else:raise ProjectionError('cisco_projection.unsupported_shape')
            body=b.groupdict()
            if h['vendor']=='PIX':
                need(kind in ('ports','icmp') and hostkind=='ip_host' and body['h1'] is None,'unsupported_shape')
            else:
                need(hostkind!='slash_host' and body['h1'] is not None
                     and (kind!='numbered' or hostkind=='hostless'),'unsupported_shape')
            family=f"{h['vendor'].lower()}-106023-{kind}-"+('hostless' if hostkind=='hostless' else 'host')
        else:
            need(h['vendor']=='ASA','unsupported_shape')
            b=ACL.fullmatch(h['body']);need(b is not None,'unsupported_shape')
            body=b.groupdict();kind='first-hit' if body['first'] else 'interval'
            need(body['h1'] is not None and (kind!='first-hit' or hostkind!='hostless'),'unsupported_shape')
            family='asa-106100-'+kind+'-'+('hostless' if hostkind=='hostless' else 'host')
        for k in ('src_ip','dst_ip'):need(_ip(body[k]),'unsupported_shape')
        for k,maximum in (('src_port',65535),('dst_port',65535),('icmp_type',255),('icmp_code',255),
                          ('protocol_number',255),('hit_count',(1<<53)-1),('interval',(1<<53)-1)):
            if body.get(k) is not None:_number(body[k],maximum)
        return family,kind,hostkind,h,body
    except (ValueError,TypeError,KeyError,UnicodeError,OverflowError):
        raise ProjectionError('cisco_projection.unsupported_shape') from None


class _Generator:
    """Domain-separated PRF depends only on owner seed, teaching ordinal and field."""
    def __init__(self,seed,ordinal):
        self.seed=seed;self.ordinal=ordinal
    def n(self,label,maximum):
        block=hmac.digest(self.seed,f'ares-cisco-synthetic-v1:{self.ordinal}:{label}'.encode(),'sha256')
        return int.from_bytes(block,'big')%maximum
    def integer(self,label,width,maximum,*,padded=False):
        low=0 if width==1 or padded else 10**(width-1)
        high=min(10**(width-1)-1 if padded else 10**width-1,maximum)
        # Preserve numeric lexeme width and leading-zero shape, not its value.
        need(low<=high,'numeric_width')
        return str(low+self.n(label,high-low+1)).zfill(width)
    def ip(self,label,*,exclude=()):
        count=len(DOC_NETS)*254;index=self.n(label,count)
        for i in range(count):
            at=(index+i)%count
            value=DOC_NETS[at//254]+'.'+str(1+at%254)
            if value not in exclude:return value
        raise ProjectionError('cisco_projection.identity_collision')
    def token(self,label,v):
        # Only the public punctuation skeleton is retained. Every alnum run
        # is independently generated; none of its original characters copied.
        out=[]
        for i,piece in enumerate(re.split(r'([_#./-])',v)):
            if not piece:continue
            if piece in '_#./-' and len(piece)==1:
                out.append(piece);continue
            name=f'{label}-{i}'
            if piece.isdecimal():out.append(self.integer(name,min(len(piece),16),10**min(len(piece),16)-1,padded=len(piece)>1 and piece[0]=='0'))
            else:
                # A fixture prefix deliberately replaces rather than hashes
                # any real hostname/interface/ACL identity.
                out.append('fixture'+''.join(chr(97+self.n(name+str(j),26)) for j in range(5)))
        generated=''.join(out)
        need(0<len(generated)<=128,'token_width')
        return generated
    def hash(self,label,value):
        width=len(value)-2
        return '0x'+''.join('0123456789abcdef'[self.n(label+str(i),16)] for i in range(width))


def project(raw,seed,ordinal):
    need(type(seed) is bytes and 16<=len(seed)<=256 and type(ordinal) is int and ordinal>=0,'seed')
    family,kind,hostkind,h,b=shape(raw);g=_Generator(seed,ordinal)
    host=h['host']
    if host is not None:
        host=g.ip('host',exclude=(h['host'],b['src_ip'],b['dst_ip'])) if hostkind=='ip_host' else g.token('host',host)
        need(host!=h['host'],'identity_collision')
    hostpart='' if host is None else ' '+host+' '
    if len(h['day'])==2 and h['day'][0]=='0':day=f"{1+g.n('padded-day',9):02}"
    else:
        day=g.integer('day',len(h['day']),28)
        if day=='0':day='1'
    clock=f"{g.n('hour',24):02}:{g.n('min',60):02}:{g.n('sec',60):02}"
    header=f"<{g.integer('pri',len(h['pri']),191,padded=len(h['pri'])>1 and h['pri'][0]=='0')}>{MONTHS[g.n('month',12)]}{h['space']}{day} 2026 {clock}{hostpart}: %{h['vendor']}-{h['severity']}-{h['id']}: "
    sz=g.token('src-zone',b['src_zone']);dz=g.token('dst-zone',b['dst_zone'])
    original_ips=(h['host'],b['src_ip'],b['dst_ip'])
    si=g.ip('src-ip',exclude=(*original_ips,host));di=g.ip('dst-ip',exclude=(*original_ips,host,si));acl=g.token('acl',b['acl'])
    # Numeric widths are shapes only; no original ports/counters copied.
    num=lambda k,maximum:g.integer(k,len(b[k]),maximum,padded=len(b[k])>1 and b[k][0]=='0')
    if kind=='ports':
        body=f"Deny {b['protocol']} src {sz}:{si}/{num('src_port',65535)} dst {dz}:{di}/{num('dst_port',65535)} by access-group \"{acl}\""
    elif kind=='icmp':
        body=f"Deny icmp src {sz}:{si} dst {dz}:{di} (type {num('icmp_type',255)}, code {num('icmp_code',255)}) by access-group \"{acl}\""
    elif kind=='numbered':
        body=f"Deny protocol {num('protocol_number',255)} src {sz}:{si} dst {dz}:{di} by access-group \"{acl}\""
    else:
        tail='first hit' if kind=='first-hit' else num('interval',(1<<53)-1)+'-second interval'
        body=f"access-list {acl} denied {b['protocol']} {sz}/{si}({num('src_port',65535)}) -> {dz}/{di}({num('dst_port',65535)}) hit-cnt {num('hit_count',(1<<53)-1)} {tail}"
    if b['h1'] is not None:body+=f" [{g.hash('hash-one',b['h1'])}, {g.hash('hash-two',b['h2'])}]"
    result=(header+body).encode('ascii')
    try:selected=shape(result)
    except ProjectionError:raise ProjectionError('cisco_projection.projection_shape_mismatch') from None
    need(selected[:3]==(family,kind,hostkind),'projection_shape_mismatch')
    # Only documentation IPs are permitted in generated material; host tokens
    # never escape the recognized grammar. No original raw digest or ID leaves.
    for ip in re.findall(IP,result.decode()):
        need(any(ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(net+'.0/24') for net in DOC_NETS),'projection_address')
    return family,result


def generate(rows,labels,seed):
    """Only TRAIN rows enter shape classification/generation. No withheld values."""
    need(len(rows)==len(labels),'split_shape')
    teaching=defaultdict(list);counts=Counter();partition=Counter();unsupported=0;ordinal=0
    for row,label in zip(rows,labels):
        if row.source!=CISCO:continue
        need(label in ('train','control','holdout'),'split_shape')
        partition[label]+=1
        if label!='train':continue
        ordinal+=1
        try:family,fixture=project(row.raw,seed,ordinal)
        except ProjectionError as e:
            if str(e)!='cisco_projection.unsupported_shape':raise
            unsupported+=1;continue
        teaching[family].append(fixture);counts[family]+=1
    all_values=[r for values in teaching.values() for r in values]
    need(len(set(all_values))==len(all_values),'synthetic_collision')
    return dict(teaching),{'partition_records':dict(partition),'train_projected':len(all_values),
                           'train_unsupported':unsupported,'families':dict(sorted(counts.items())),
                           'control_or_holdout_projected':0}


def _private_read(path,maximum):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and not st.st_mode&0o077
             and 0<st.st_size<=maximum,'private_input')
        data=f.read(maximum+1);need(len(data)==st.st_size,'private_input')
        return data


def write_output(root,teaching,manifest):
    # Fresh owner directory only, no overwrite or existing symlink.
    root=Path(root);parent=root.parent
    st=parent.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077
                           and not parent.is_symlink(),'private_parent')
    root.mkdir(mode=0o700)
    def write(path,data):
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
    files={}
    for family,rows in sorted(teaching.items()):
        need(re.fullmatch(r'[a-z0-9-]+',family) is not None,'family_shape')
        data=b'\n'.join(rows)+b'\n';filename=family+'.log'
        write(root/filename,data)
        files[family]={'file':filename,'records':len(rows),'sha256':hashlib.sha256(data).hexdigest()}
    manifest={**manifest,'files':files}
    write(root/'manifest.json',canonical_json(manifest))
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    return manifest


def run(repo,salt,root,*,approve):
    need(approve is True,'local_projection_approval')
    rows,inventory=read_corpus(repo);labels,split=group_split(rows,salt)
    teaching,report=generate(rows,labels,salt)
    manifest={'format':FORMAT,'corpus_commit':CORPUS_COMMIT,'source':CISCO,
        'source_blob':inventory[CISCO]['blob'],'source_sha256':inventory[CISCO]['sha256'],'split':split,
        'classification':'generated_synthetic_fixture_candidates','owner_egress_approval':False,
        'original_values_or_row_mapping_emitted':False,'report':report}
    return write_output(root,teaching,manifest)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--corpus-repo',type=Path,required=True)
    p.add_argument('--salt-file',type=Path,required=True);p.add_argument('--output-dir',type=Path,required=True)
    p.add_argument('--approve-local-synthetic-projection',action='store_true',required=True);a=p.parse_args(argv)
    try:
        manifest=run(a.corpus_repo,_private_read(a.salt_file,256),a.output_dir,approve=a.approve_local_synthetic_projection)
        print(canonical_json({'format':FORMAT,'report':manifest['report'],'manifest_digest':content_digest(manifest),'external_model_authorized':False}).decode())
        return 0
    except Exception as e:
        print(canonical_json({'error':str(e) if isinstance(e,ProjectionError) else 'cisco_projection.failed_closed'}).decode());return 1
if __name__=='__main__':raise SystemExit(main())
