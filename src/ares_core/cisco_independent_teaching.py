"""Owner-local independent synthetic ASA parser material; never reads a corpus."""
from __future__ import annotations
import argparse,hashlib,hmac,os,stat
from pathlib import Path
from .contracts import canonical_json,content_digest
from .parser_controls import freeze_controls

FORMAT='ares.local.cisco-independent-teaching/1'
FAMILIES=('asa-106023-numbered-hostless','asa-106100-interval-host','asa-106100-interval-hostless')
DOCS='https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/asa-syslog/syslog-messages-101001-to-199021.html'
DOC_NETS=('192.0.2','198.51.100','203.0.113')

class IndependentTeachingError(ValueError):pass

def need(ok,reason):
    if not ok:raise IndependentTeachingError('cisco_independent.'+reason)

class _Fixture:
    def __init__(self,seed,family,lane,index):
        self.seed=seed;self.domain=f'ares-asa-independent-fixture-v1:{family}:{lane}:{index}:'
    def n(self,key,max_value):
        return int.from_bytes(hmac.digest(self.seed,(self.domain+key).encode(),'sha256'),'big')%max_value
    def name(self,key):
        return 'fixture-'+''.join(chr(97+self.n(key+str(i),26)) for i in range(10))
    def ip(self,key,net):
        return DOC_NETS[net]+'.'+str(1+self.n(key,254))
    def hex(self,key,width):
        return '0x'+''.join('0123456789abcdef'[self.n(key+str(i),16)] for i in range(width))

def _declared(facts):
    """Oracle from independently declared lexical values, not candidate output."""
    return {k:{'state':'present','path':'template:'+k,'value':v} for k,v in facts.items()}

def _positive(seed,family,lane,index,*,boundary=False):
    f=_Fixture(seed,family,lane,index)
    facts={'pri':str(128+f.n('pri',64)),
           'date_local':f"{('Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec')[f.n('month',12)]} {1+f.n('day',28):02} 2030",
           'clock_local':f"{f.n('h',24):02}:{f.n('m',60):02}:{f.n('s',60):02}",
           'src_zone':f.name('source-zone'),'src_ip':f.ip('source-ip',0),
           'dst_zone':f.name('destination-zone'),'dst_ip':f.ip('destination-ip',1),
           'acl':f.name('acl'),'hash1':f.hex('hash1',1 if boundary else 8),'hash2':f.hex('hash2',8 if boundary else 1)}
    if boundary:
        facts['src_ip']='192.0.2.1';facts['dst_ip']='198.51.100.254'
        facts['date_local']=f"Feb  {1+f.n('single-day',9)} 2032";facts['clock_local']='00:00:00'
    header=f"<{facts['pri']}>{facts['date_local']} {facts['clock_local']}"
    if family=='asa-106023-numbered-hostless':
        facts['protocol_number']=str((0 if lane=='validation' else 255) if boundary else (47,50,51)[index%3])
        raw=(f"{header}: %ASA-4-106023: Deny protocol {facts['protocol_number']} "
             f"src {facts['src_zone']}:{facts['src_ip']} dst {facts['dst_zone']}:{facts['dst_ip']} "
             f'by access-group "{facts["acl"]}" [{facts["hash1"]}, {facts["hash2"]}]')
    else:
        if family=='asa-106100-interval-host':
            facts['host']=f.ip('device',2);header+=f" {facts['host']} "
        facts.update(severity=str((4 if boundary else 5+index%2)),protocol=('tcp','udp')[index%2],
            src_port=str((0 if lane=='validation' else 65535) if boundary else 1024+f.n('sport',64000)),
            dst_port=str((65535 if lane=='validation' else 0) if boundary else (443,53,8443)[index%3]),
            hit_count=str((1 if boundary else 2+f.n('count',98))),
            interval=str((1 if lane=='validation' else 3600) if boundary else (30,60,300)[index%3]))
        raw=(f"{header}: %ASA-{facts['severity']}-106100: access-list {facts['acl']} denied {facts['protocol']} "
             f"{facts['src_zone']}/{facts['src_ip']}({facts['src_port']}) -> "
             f"{facts['dst_zone']}/{facts['dst_ip']}({facts['dst_port']}) hit-cnt {facts['hit_count']} "
             f"{facts['interval']}-second interval [{facts['hash1']}, {facts['hash2']}]")
    return raw,{'outcome':'unique_match','captures':_declared(facts),'residual':''}

def _row(id_,category,raw,expected):
    return {'id':id_,'category':category,'raw':raw,'expected':expected}

def material(seed):
    need(type(seed) is bytes and 16<=len(seed)<=256,'seed')
    out={};all_rows=set()
    for i,family in enumerate(FAMILIES):
        training=[_positive(seed,family,'training',j)[0] for j in range(3)]
        contract=None;lanes={}
        for lane in ('validation','blind'):
            r,p=_positive(seed,family,lane,0);b,e=_positive(seed,family,lane,1,boundary=True)
            other=FAMILIES[(i+1)%len(FAMILIES)]
            n,_=_positive(seed,other,lane+'-peer-negative-'+family,0)
            malformed,_=_positive(seed,family,lane+'-malformed',0)
            malformed+=' INVALID-TRAILER'
            lanes[lane]=freeze_controls([
                _row(lane+'-positive','positive',r,p),
                _row(lane+'-boundary','boundary',b,e),
                _row(lane+'-other-family','negative',n,{'outcome':'candidate_rejected','captures':None,'residual':n}),
                _row(lane+'-malformed','negative',malformed,{'outcome':'unknown_format','captures':None,'residual':malformed})])
            if contract is None:
                contract={'purpose':'parser_only_exact_lexical_capture','family':family,
                          'capture_contract':{k:{'required':True,'path':'template:'+k,'type':'source_lexeme_string'} for k in p['captures']},
                          'source_time':'Preserve date_local as exact three-word lexeme and clock_local as exact time token; no timezone inference.',
                          'framing':'Full record only. Do not match the other supported host-presence/protocol branch or trailing garbage.',
                          'fixed_markers':'Vendor, message identifier, and literal action are framing; they are not inferred semantic fields.',
                          'provenance':'Independent synthetic fixture generation; no original corpus values or withheld records.'}
        values=training+[x['raw'] for lane in lanes.values() for x in lane]
        need(len(set(values))==len(values) and not (set(values)&all_rows),'lane_collision')
        all_rows.update(values)
        out[family]={'training':training,'controls':lanes['validation'],'blind_controls':lanes['blind'],'owner_contract':contract}
    return out

def _seed(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1 and not st.st_mode&0o077
             and 16<=st.st_size<=256,'private_seed')
        value=f.read(257);need(len(value)==st.st_size,'private_seed')
        return value

def output(root,seed,*,approve):
    need(approve is True,'local_generation_approval')
    values=material(seed);root=Path(root);st=root.parent.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077 and not root.parent.is_symlink(),'private_parent')
    root.mkdir(mode=0o700)
    def write(name,data,num):
        fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        return {'file':name,'records':num,'sha256':hashlib.sha256(data).hexdigest()}
    files={}
    for name,p in values.items():
        files[name]={'training':write(name+'.training.log',('\n'.join(p['training'])+'\n').encode('ascii'),len(p['training'])),
                     'validation':write(name+'.validation.json',canonical_json(p['controls']),len(p['controls'])),
                     'blind':write(name+'.blind.json',canonical_json(p['blind_controls']),len(p['blind_controls'])),
                     'contract':write(name+'.contract.json',canonical_json(p['owner_contract']),1)}
    manifest={'format':FORMAT,'classification':'independently_authored_synthetic_fixture_candidates','owner_egress_approval':False,
        'provenance':'reviewed lexical grammar and independently authored fixture facts, no corpus material',
        'seed_fingerprint':hashlib.sha256(seed).hexdigest(),'references':[DOCS],'files':files,'blocked_formats':['unreviewed-comma-delimited-wire-grammar'],
        'blind_claim':'Separate owner-local controls only; no claim of previously unseen real corpus.'}
    write('manifest.json',canonical_json(manifest),1)
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    return manifest

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);p.add_argument('--seed-file',type=Path,required=True)
    p.add_argument('--output-dir',type=Path,required=True);p.add_argument('--approve-local-generation',required=True,action='store_true');a=p.parse_args(argv)
    try:
        m=output(a.output_dir,_seed(a.seed_file),approve=a.approve_local_generation)
        print(canonical_json({'format':FORMAT,'families':len(m['files']),'manifest_digest':content_digest(m),'external_model_authorized':False}).decode());return 0
    except Exception as e:
        print(canonical_json({'error':str(e) if isinstance(e,IndependentTeachingError) else 'cisco_independent.failed_closed'}).decode());return 1
if __name__=='__main__':raise SystemExit(main())
