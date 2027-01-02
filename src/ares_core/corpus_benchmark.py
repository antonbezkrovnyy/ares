"""Owner-local, aggregate-only benchmark of one pinned legacy raw corpus.

This is an experimental measurement harness, not a production ingress route,
new source bootstrap, LLM invocation or legacy rule import. All raw observations
stay in memory and go only to the local, verified ARES evaluator.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import time
from uuid import UUID

from .asa106100_fixture import SOURCE
from .asa106100_multimodule_fixture import (
    owner_multimodule_rules, declared_multimodule_expected,
)
from .compiler import compile_bundle
from .domains.pipeline import evaluate
from .f07_pilot import RustRuntime

CORPUS_COMMIT = '7e52eaaeb3da444666aa340cc1ec1df47d0bbebd'
# (path, Git blob, exact byte SHA-256). Raw logs are not bundled or fetched.
CORPUS = (
    ('artifact_cisco_firewall.log','eca9b68d4880ca8a9155abd5cbc112141ad1410e','d6fe775e2bb4d556e193a8a2e102171df20ffa5f809a10b17a60f9925f06939c'),
    ('artifact_edr_av.log','14f1042f49f385cc86b1313dfbb4e5097e6895b3','5c6c3e2130c3fd7adfce1e660b93b79c034e0695bb9722cf8edc5f80d28a905e'),
    ('artifact_juniper.log','942eb2a8f467c981459ac82612f412ddeb94aa83','d6537859827e0a4b13e13d4173fad5a06191b0a1c7076b592019d27c56562ff7'),
    ('artifact_paloalto.log','77a1f036dc73dafb639b96fd9a77359a12aafd69','995271ec870bef7550452959005c5bfe2c882d5c9c777f768f73aded762219bf'),
    ('auditd_linux.log','8a5c2113f6110f6326c9fd0b4e079e4f3b033b8f','fe7250b4f67f60ba20565b60f14e2bd9fbf7a5a0184dfffdbfab49462bf0c0b6'),
    ('crypto_kontinent.log','8f91e5de5db5f713604b4995d5372aab8a39d249','bc90a92dc7b02f0e198876a3fb95f1b05a3e9477dd313201eba0b2f7d2e71703'),
    ('cybercamp_art_audit.log','bf49e5d3c149863d6e0e990ff1c548208d2ee7ff','0913dca3bf6aeb4d7b687d8b2e1c1366c0e16803fb402b79ea85175abe43c61e'),
    ('cybercamp_art_unix.log','b227a64600191dd7f86a45b886aebeec5c4cadd5','c05d936009c4e69e0a14faf2bcbeb3d8db3970bb1abba97e3ab5693a59902426'),
    ('mail_communigate.log','da1ce5d3414af788f79c86f1a90af10cfb5547bd','6ac7af9d13078738cdd1418a8dd58ee5b4d2f3e7894e31897bcae9bec09e76d3'),
    ('web_nginx.log','e0c33fa8ff0b6deb6b96b8540a7fcdb3235ed0a4','1d5c09cef662e77778e8faea099a2b4d42c952dd3c28707c88c88cd9016602cc'),
)
CISCO = CORPUS[0][0]
EXPOSED_CISCO_LINES = frozenset((1,2,5,6,17,21,31,33))  # earlier documented source samples
SPLITS = ('train','control','holdout')
AUDIT_GROUP = re.compile(rb'\baudit\((\d{1,20}(?:\.\d{1,12})?):(\d{1,20})\)')
ASA_FAMILY = re.compile(rb'%ASA-\d+-(106023|106100):')
NATIVE_INPUTS = ('runtime','src/ares_core/normalization_primitives.json','schemas/f05/fixtures','schemas/f07/fixtures')


class CorpusBenchmarkError(ValueError):
    """Closed error codes only: never raw content or local paths."""


def need(condition, reason):
    if not condition:
        raise CorpusBenchmarkError(reason)


def sha(data): return hashlib.sha256(data).hexdigest()


def digest_id(value):
    return str(UUID(bytes=hashlib.sha256(value).digest()[:16], version=4))


def git(repo, *args):
    """Read exact local git objects; no writes, interactive prompts or lazy fetch."""
    env = {'PATH':os.environ.get('PATH',os.defpath),'LANG':'C.UTF-8',
           'GIT_TERMINAL_PROMPT':'0','GIT_OPTIONAL_LOCKS':'0','GIT_NO_LAZY_FETCH':'1',
           'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull,'GIT_ALLOW_PROTOCOL':''}
    try:
        return subprocess.run(['git','-C',str(repo),'-c','protocol.allow=never',*args],
                              check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              timeout=20,env=env).stdout
    except (OSError,subprocess.SubprocessError):
        raise CorpusBenchmarkError('corpus.local_object_unavailable') from None


@dataclass(frozen=True)
class Record:
    source: str
    line: int
    raw: bytes = field(repr=False)
    prior_exposure: bool = False
    block_size: int = 16


def read_corpus(repo):
    rows=[]; inventory={}
    for name, blob, expected in CORPUS:
        spec=f'{CORPUS_COMMIT}:test_data/{name}'
        need(git(repo,'rev-parse',spec).decode().strip()==blob,'corpus.blob_mismatch')
        raw_file=git(repo,'show',spec)
        need(sha(raw_file)==expected,'corpus.content_mismatch')
        # The pinned corpus was verified LF-only and strict UTF-8. Refuse an
        # unexplained framing change, not silently transform evidence.
        need(raw_file.endswith(b'\n') and b'\r' not in raw_file,'corpus.framing')
        lines=raw_file[:-1].split(b'\n'); unique=set(); block=4 if len(lines)<=50 else 16
        for number,raw in enumerate(lines,1):
            need(bool(raw.strip()) and len(raw)<=4096,'corpus.record_bound')
            try: raw.decode('utf-8','strict')
            except UnicodeError: raise CorpusBenchmarkError('corpus.record_encoding') from None
            unique.add(raw)
            rows.append(Record(name,number,raw,name==CISCO and number in EXPOSED_CISCO_LINES,block))
        inventory[name]={'blob':blob,'sha256':expected,'bytes':len(raw_file),'records':len(lines),
                         'unique_exact':len(unique),'duplicates':len(lines)-len(unique),
                         'max_record_bytes':max(map(len,lines))}
    return rows,inventory


def group_split(rows, salt):
    """Union exact duplicate bytes globally, audit serials and nearby records.

    Audit serial groups preserve multi-line events. Other sources use contiguous
    blocks (4 for small sources, 16 otherwise), not individual random records.
    Any previously documented Cisco sample forces its connected group to train.
    Group identities are keyed HMACs used only in memory; no row hashes emitted.
    """
    need(type(salt) is bytes and 16<=len(salt)<=256,'corpus.split_salt')
    roots=list(range(len(rows)))
    def find(i):
        while roots[i]!=i:
            roots[i]=roots[roots[i]];i=roots[i]
        return i
    def join(a,b):
        a,b=find(a),find(b)
        if a!=b:roots[max(a,b)]=min(a,b)
    exact={};near={}
    for i,r in enumerate(rows):
        previous=exact.setdefault(r.raw,i);join(i,previous)
        match=AUDIT_GROUP.search(r.raw) if 'audit' in r.source else None
        # Conservatively group equal source-local audit event IDs. Missing IDs
        # fall back to contiguous physical blocks; no inferred event grouping.
        key=(r.source,b'audit',*match.groups()) if match else (r.source,b'block',(r.line-1)//r.block_size)
        previous=near.setdefault(key,i);join(i,previous)
    groups=defaultdict(list)
    for i in range(len(rows)):groups[find(i)].append(i)
    split=[None]*len(rows); forced=0
    for members in groups.values():
        r=min((rows[i] for i in members),key=lambda x:(x.source,x.line))
        key=f'{r.source}:{r.line}'.encode()
        bucket=int.from_bytes(hmac.digest(salt,b'ares-corpus-group-v1\0'+key,'sha256')[:8],'big')%100
        exposed=any(rows[i].prior_exposure for i in members)
        chosen='train' if exposed or bucket<60 else 'control' if bucket<80 else 'holdout'
        if exposed:forced+=len(members)
        for i in members:split[i]=chosen
    seen={}
    for r,s in zip(rows,split):
        need(seen.setdefault(r.raw,s)==s,'corpus.duplicate_split')
    return split,{'algorithm':'group-hmac-sha256/1','ratio':[60,20,20],
                  'salt_fingerprint':sha(salt),'groups':len(groups),'forced_train_records':forced,
                  'global_unique_exact':len(seen),'exact_duplicate_cross_split':0}


def partition_counts(rows, split, inventory):
    for name,data in inventory.items():
        counts=Counter(s for row,s in zip(rows,split) if row.source==name)
        data['split_records']={s:counts[s] for s in SPLITS}
        data['eligible_three_way']=all(counts[s]>0 for s in SPLITS)
        data['status']='existing_owner_fixture' if name==CISCO else 'source_not_bootstrapped'


def synthetic_controls(scope):
    """Independent, explicitly synthetic ASA fixture oracle, no real rows."""
    f={'pri':'132','event_time_local':'Feb 12 2023 13:00:30','host':'203.0.113.201','severity':'4',
       'acl':'benchmark-synthetic','action':'denied','protocol':'tcp','src_zone':'outside','src_ip':'192.0.2.8',
       'src_port':'14015','dst_zone':'dmz','dst_ip':'198.51.100.11','dst_port':'22',
       'hit_count':'1','hit_status':'first hit','hash1':'0x1234abcd','hash2':'0x0'}
    def text(v):
        return ('<{pri}>{event_time_local} {host} : %ASA-{severity}-106100: access-list {acl} {action} {protocol} '
                '{src_zone}/{src_ip}({src_port}) -> {dst_zone}/{dst_ip}({dst_port}) hit-cnt {hit_count} {hit_status} '
                '[{hash1}, {hash2}]').format(**v)
    def changed(**kw):return {**f,**kw}
    edge=changed(event_time_local='Feb 29 2024 00:00:00',host='benchmark-synthetic-edge',src_port='0',dst_port='65535',hit_count='9007199254740991',hash2='0x00000000')
    def negative(outcome, diag):return {'outcome':outcome,'diagnostics':[diag]}
    cases=(('positive','positive',text(f),declared_multimodule_expected(f,'2023-02-12T13:00:30Z')),
           ('boundary','boundary',text(edge),declared_multimodule_expected(edge,'2024-02-29T00:00:00Z')),
           ('other-message','negative',text(f).replace('-106100:','-106023:'),negative('unknown_format','parser.no_match')),
           ('wrong-ip','negative',text(changed(src_ip='192.0.002.1')),negative('unknown_format','parser.no_match')),
           ('invalid-port','negative',text(changed(src_port='65536')),negative('normalization_error','normalization.source_port.range')),
           ('invalid-timestamp','negative',text(changed(event_time_local='Feb 30 2023 13:00:30')),negative('normalization_error','normalization.event_time.invalid')),
           ('other-class','negative',text(changed(action='permitted')),negative('taxonomy_error','taxonomy.no_class')))
    return [{'id':'benchmark.asa.'+name,'category':cat,'raw':raw,'expected':expected,'scope':scope,'source':SOURCE,
             'observation_id':digest_id(('control:'+name).encode())} for name,cat,raw,expected in cases]


def cisco_family(raw):
    m=ASA_FAMILY.search(raw)
    return m.group(1).decode('ascii') if m else 'other_or_unidentified'


def input_record(row, scope):
    return {'source':SOURCE,'scope':scope,'raw':row.raw.decode('utf-8'),
            'observation_id':digest_id(f'{CORPUS_COMMIT}:{row.source}:{row.line}'.encode())}


def summary(results, labels):
    out=Counter(r['outcome'] for r in results)
    diags=Counter(d for r in results for d in r['diagnostics'])
    by_split={s:dict(Counter(r['outcome'] for r,label in zip(results,labels) if label==s)) for s in SPLITS}
    return {'records':len(results),'outcomes':dict(out),'diagnostics':dict(diags),'split_outcomes':by_split,
            'unique_parsed':sum(out[k] for k in ('normalization_error','taxonomy_error','complete')),
            'normalized':sum(out[k] for k in ('taxonomy_error','complete')),'complete':out['complete']}


def native_matches_reference(native, reference, bundle_id):
    """Native adds the exact admitted bundle reference; Python has no bundle.

    Compare every other returned field, including complete typed modules and
    qualified lineage. An absent, wrong or extra binding is not parity.
    """
    if reference.get('event') is None:
        return native==reference
    event=native.get('event')
    if type(event) is not dict or event.get('bundle_id')!=bundle_id:
        return False
    projected={**native,'event':{k:v for k,v in event.items() if k!='bundle_id'}}
    return projected==reference


def timing(elapsed, count):
    return {'elapsed_seconds':round(elapsed,6),'records_per_second':round(count/max(elapsed,1e-9),2)}


def native_provenance(native, manifest, native_source_repo, ares_repo):
    try: m=json.loads(manifest.read_text())
    except (OSError,ValueError):raise CorpusBenchmarkError('corpus.runtime_manifest') from None
    refs=('format','repository','source_commit','rust_toolchain','target','file','sha256')
    need(type(m) is dict and set(m)==set(refs) and m['format']=='ares.runtime.build/1' and
         m['repository']=='antonbezkrovnyy/ares' and m['rust_toolchain']=='1.85.1' and
         m['target']=='x86_64-unknown-linux-gnu' and m['file']=='ares-runtime' and
         re.fullmatch('[0-9a-f]{40}',m['source_commit'] or '') is not None and
         re.fullmatch('[0-9a-f]{64}',m['sha256'] or '') is not None,'corpus.runtime_manifest')
    need(native.is_file() and os.access(native,os.X_OK) and sha(native.read_bytes())==m['sha256'],'corpus.runtime_digest')
    identities={}
    for name in NATIVE_INPUTS:
        src=git(native_source_repo,'rev-parse',m['source_commit']+':'+name).decode().strip()
        current=git(ares_repo,'rev-parse','HEAD:'+name).decode().strip()
        need(src==current,'corpus.runtime_source_mismatch');identities[name]=src
    return {'source_commit':m['source_commit'],'sha256':m['sha256'],'rust_toolchain':m['rust_toolchain'],
            'matching_git_objects':identities}


def run(corpus_repo,salt,ares_repo,*,native=None,manifest=None,native_source_repo=None):
    rows,inventory=read_corpus(corpus_repo);split,groups=group_split(rows,salt);partition_counts(rows,split,inventory)
    cisco=[(r,s) for r,s in zip(rows,split) if r.source==CISCO]
    scope={k:digest_id(('benchmark-scope:'+k).encode()) for k in ('installation_id','tenant_id','environment_id')}
    records=[input_record(r,scope) for r,_ in cisco];labels=[s for _,s in cisco]
    report={'format':'ares.real-corpus-benchmark/1','corpus':{'repository':'antonbezkrovnyy/react-open-agent',
            'commit':CORPUS_COMMIT,'files':inventory,'physical_records':len(rows),'groups':groups},
            'ares_source_commit':git(ares_repo,'rev-parse','HEAD').decode().strip(),
            'benchmark_source_sha256':sha(Path(__file__).read_bytes()),'raw_or_row_digests_emitted':False,
            'external_model_calls':0,'labels':'ungraded raw coverage; independent real-event oracle not supplied',
            'framing':'one LF physical line; audit logical grouping only for split; not logical-event completeness',
            'configured_profile':'owner ASA106100 source fixture; other files not evaluated/no bootstrap',
            'timestamp_policy':'source offset unknown; +00:00 is a conditional scenario, not attested UTC',
            'python_reference':{}}
    conditional=None
    for offset in (None,'+00:00'):
        rules=owner_multimodule_rules(offset);start=time.perf_counter()
        results=[evaluate(rules,x['raw'],x['scope'],x['source'],x['observation_id']) for x in records]
        elapsed=time.perf_counter()-start;stats=summary(results,labels);stats['timing']=timing(elapsed,len(records))
        families=defaultdict(Counter)
        for (r,_),x in zip(cisco,results):families[cisco_family(r.raw)][x['outcome']]+=1
        stats['family_outcomes']={k:dict(v) for k,v in families.items()}
        # Full same-observation deterministic replay, no state writes/LLM.
        replay=[evaluate(rules,x['raw'],x['scope'],x['source'],x['observation_id']) for x in records]
        stats['exact_same_observation_replay']=sum(a==b for a,b in zip(results,replay));need(stats['exact_same_observation_replay']==len(records),'corpus.reference_replay')
        report['python_reference']['unknown_offset' if offset is None else 'conditional_plus_0000']=stats
        if offset is not None:conditional=results
    if native is None:
        report['native']={'status':'not_run_no_verified_binary'}
    else:
        need(manifest is not None and native_source_repo is not None,'corpus.runtime_provenance_required')
        provenance=native_provenance(native,manifest,native_source_repo,ares_repo)
        rt=RustRuntime(native,isolated_environment=True);controls=synthetic_controls(scope)
        bundle=compile_bundle(owner_multimodule_rules('+00:00'),controls)
        gate=rt.gate(bundle,controls);need(gate.get('passed') is True,'corpus.native_gate_failed')
        def batch_run():
            out=[]
            for i in range(0,len(records),128):
                b=rt.evaluate(bundle,records[i:i+128]);need(len(b)==len(records[i:i+128]),'corpus.native_denominator');out.extend(b)
            return out
        start=time.perf_counter();actual=batch_run();elapsed=time.perf_counter()-start
        again=batch_run();stats=summary(actual,labels);stats.update({'status':'executed','provenance':provenance,
            'source_offset_assumption':'+00:00','bundle_id':bundle['manifest']['bundle_id'],
            'independent_synthetic_controls':len(controls),'gate_passed':True,
            'exact_python_reference_matches_after_native_bundle_binding':sum(native_matches_reference(a,b,bundle['manifest']['bundle_id']) for a,b in zip(actual,conditional)),
            'native_complete_bundle_binding_matches':sum(x.get('event',{}).get('bundle_id')==bundle['manifest']['bundle_id'] for x in actual if x.get('event') is not None),
            'exact_same_observation_replay':sum(a==b for a,b in zip(actual,again)),
            'timing_batched_subprocess_128':timing(elapsed,len(actual)),
            'unknown_offset_native':'not_admitted; independent positive full-event controls cannot pass without timestamp context'})
        need(stats['exact_python_reference_matches_after_native_bundle_binding']==len(records),'corpus.native_reference_mismatch')
        need(stats['exact_same_observation_replay']==len(records),'corpus.native_replay_mismatch')
        report['native']=stats
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--corpus-repo',type=Path,required=True,help='local pinned repository object store; no download')
    p.add_argument('--salt-file',type=Path,required=True,help='owner-local 16..256 byte stable split salt')
    p.add_argument('--ares-repo',type=Path,default=Path.cwd())
    p.add_argument('--runtime-bin',type=Path)
    p.add_argument('--runtime-manifest',type=Path)
    p.add_argument('--runtime-source-repo',type=Path)
    a=p.parse_args()
    try:
        report=run(a.corpus_repo,a.salt_file.read_bytes(),a.ares_repo,native=a.runtime_bin,
                   manifest=a.runtime_manifest,native_source_repo=a.runtime_source_repo)
    except Exception as e:
        # Stable local errors only. Never print raw input, output, or exception text.
        reason=str(e) if isinstance(e,CorpusBenchmarkError) else type(e).__name__
        p.exit(2,'Benchmark failed: '+reason+'\n')
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=='__main__':main()
