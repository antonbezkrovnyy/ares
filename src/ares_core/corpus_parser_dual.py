"""Private raw corpus measurement + separately approved synthetic teaching.

No raw corpus row may enter F07 intake, a teacher callback, or owner control
material. Only exact, locally generated, manifest-bound synthetic fixtures do.
"""
from __future__ import annotations
from collections import Counter,defaultdict
from dataclasses import dataclass,field
from pathlib import Path
import re,stat,os

from .contracts import canonical_json,content_digest,load_json
from .corpus_parser_rounds import (Corpus,Teaching,Proposal,need,family,_verify_corpus,_candidate,
    _preview,_measure,_queue)
from .corpus_benchmark import CORPUS,CORPUS_COMMIT,CISCO,sha
from .cisco_teaching_projection import FORMAT as PROJECTION_FORMAT,shape,project,ProjectionError,_private_read
from .parser_controls import freeze_controls
from .domains.rules import ref
from .runtime_stand import RuntimeStand,FORMAT,_binary_digest
from .f07_pilot import RustRuntime

FORMAT_CONTROLS='ares.local.cisco-owner-parser-controls/1'
REPORT='ares.corpus.parser-dual-rounds/1'

@dataclass(frozen=True)
class Projected:
    manifest:dict
    manifest_sha256:str
    files:dict=field(repr=False)
    body:bytes=field(repr=False)

@dataclass(frozen=True)
class Controls:
    document:dict=field(repr=False)
    sha256:str
    projection_sha256:str
    body:bytes=field(repr=False)

def _shape(raw):
    try:return shape(raw)[0]
    except ProjectionError as e:
        if str(e)=='cisco_projection.unsupported_shape':return None
        raise

def read_projected(root,corpus,*,expected_sha256,authorize):
    need(authorize is True,'projection_approval')
    _verify_corpus(corpus);root=Path(root);st=root.lstat()
    need(stat.S_ISDIR(st.st_mode) and not root.is_symlink() and st.st_uid==os.getuid() and not st.st_mode&0o077,'projection_private_directory')
    body=_private_read(root/'manifest.json',256*1024);need(sha(body)==expected_sha256,'projection_manifest_digest')
    m=load_json(body);real=corpus.manifest['classification']=='owner_local_pinned_corpus'
    need(type(m) is dict and set(m)=={'format','corpus_commit','source','source_blob','source_sha256','split','classification','owner_egress_approval','original_values_or_row_mapping_emitted','report','files'}
         and m['format']==PROJECTION_FORMAT and m['classification']=='generated_synthetic_fixture_candidates'
         and m['owner_egress_approval'] is False and m['original_values_or_row_mapping_emitted'] is False
         and m['source']==corpus.manifest['filename'] and m['source_sha256']==corpus.manifest['sha256']
         and m['split']==corpus.manifest['partition']
         and m['corpus_commit']==(CORPUS_COMMIT if real else None) and m['source_blob']==(CORPUS[0][1] if real else None),'projection_binding')
    r=m['report'];need(type(r) is dict and set(r)=={'partition_records','train_projected','train_unsupported','families','control_or_holdout_projected'}
      and r['partition_records']==corpus.manifest['split_records'] and r['control_or_holdout_projected']==0
      and all(type(r[k]) is int and r[k]>=0 for k in ('train_projected','train_unsupported'))
      and r['train_projected']+r['train_unsupported']==corpus.manifest['split_records']['train'],'projection_report')
    # Rebuild exact local synthetic material independently from TRAIN only.
    # A hand-edited file with recomputed public hashes is not enough to acquire
    # a synthetic classification. Never generate from control/holdout.
    train_shapes=Counter();generated=defaultdict(list);ordinal=0
    for row,lane in zip(corpus.records,corpus.lanes):
        if lane=='train':
            ordinal+=1
            f=_shape(row.raw)
            if f is not None:
                actual,fixture=project(row.raw,corpus.split_salt,ordinal)
                need(actual==f,'projection_shape_changed')
                train_shapes[f]+=1;generated[f].append(fixture)
    need(dict(train_shapes)==r['families'] and sum(train_shapes.values())==r['train_projected']
         and set(m['files'])==set(r['families']),'projection_train_shape_counts')
    files={};seen=set();original={x.raw for x in corpus.records}
    for f,entry in m['files'].items():
        need(re.fullmatch(r'[a-z0-9-]+',f) is not None and type(entry) is dict and set(entry)=={'file','records','sha256'}
             and entry['file']==f+'.log' and type(entry['records']) is int and entry['records']==r['families'][f]>0,'projection_file_identity')
        raw=_private_read(root/entry['file'],entry['records']*4097)
        need(sha(raw)==entry['sha256'] and raw.endswith(b'\n') and b'\r' not in raw,'projection_file_digest')
        rows=tuple(raw[:-1].split(b'\n'));need(len(rows)==entry['records'] and rows==tuple(generated[f]),'projection_file_count_or_reproduction')
        for x in rows:
            need(0<len(x)<=4096 and _shape(x)==f and x not in original and x not in seen,'projection_synthetic_identity')
            seen.add(x)
        files[f]=rows
    return Projected(m,expected_sha256,files,body)

def read_controls(path,corpus,projected,*,expected_sha256,authorize):
    need(authorize is True and type(projected) is Projected,'controls_approval')
    body=_private_read(Path(path),2*1024*1024);need(sha(body)==expected_sha256,'controls_digest')
    doc=load_json(body)
    need(type(doc) is dict and set(doc)=={'format','projection_sha256','families'} and
         doc['format']==FORMAT_CONTROLS and doc['projection_sha256']==projected.manifest_sha256
         and type(doc['families']) is dict and set(doc['families'])<=set(projected.files),'controls_binding')
    banned={r.raw for r in corpus.records}|{x for rows in projected.files.values() for x in rows};seen=set()
    for f,v in doc['families'].items():
        need(type(v) is dict and set(v)=={'validation','blind'},'controls_shape')
        for lane in ('validation','blind'):
            rows=freeze_controls(v[lane])
            need({x['category'] for x in rows}=={'positive','negative','boundary'},'controls_coverage')
            for x in rows:
                raw=x['raw'].encode('utf-8','strict')
                need(raw not in banned and raw not in seen,'controls_exposure')
                if x['expected']['outcome']=='unique_match':need(_shape(raw)==f,'controls_positive_shape')
                seen.add(raw)
    return Controls(doc,expected_sha256,projected.manifest_sha256,body)

def _controls_ok(native,current,new,candidate,scope,source,controls,batch_rows):
    rows=[x for lane in ('validation','blind') for x in controls[lane]]
    raws=[x['raw'].encode('utf-8') for x in rows];target=ref(candidate)
    old=_preview(native,current,scope,source,raws,batch_rows=batch_rows)
    merged=_preview(native,new,scope,source,raws,batch_rows=batch_rows)
    passed=True
    for ctrl,before,after in zip(rows,old,merged):
        exp=ctrl['expected'];outcome=exp['outcome']
        if outcome=='unique_match':
            ok=after['outcome']=='unique_match' and after['parser']==target and after['captures']==exp['captures'] and exp['residual']==''
        elif outcome=='candidate_rejected':
            ok=before==after and target not in after['matched_parsers'] and after['outcome'] in ('unknown_format','unique_match') and exp['residual']==ctrl['raw']
        else:ok=before==after and after['outcome']=='unknown_format' and after['captures'] is None and exp['residual']==ctrl['raw']
        passed&=ok
    return len(rows),passed

def run_dual_rounds(stand,corpus,projected,controls,*,parser_port,max_rounds,batch_rows,max_training_per_family,
                    propose,activate,authorize=False):
    """Trusted local lifecycle callbacks: approve/parser-run, then publish/CAS.

    The first receives only synthetic Teaching. Independently reviewed control
    docs stay owner-local in its trusted closure; no holdout raw/output or
    original row mapping is supplied. No external model authority is created.
    """
    need(authorize is True and type(stand) is RuntimeStand and stand.format==FORMAT and corpus.source==stand.source
         and stand.source in ('synthetic.audit','cisco.asa.fixture'),'dual_isolated_approval')
    need(type(projected) is Projected and type(controls) is Controls and controls.projection_sha256==projected.manifest_sha256
         and callable(propose) and callable(activate),'dual_approval_binding')
    _verify_corpus(corpus)
    need(sha(projected.body)==projected.manifest_sha256 and load_json(projected.body)==projected.manifest
         and sha(controls.body)==controls.sha256 and load_json(controls.body)==controls.document,'dual_approval_mutated')
    for f,rows in projected.files.items():
        need(f in projected.manifest['files'] and len(rows)==projected.manifest['files'][f]['records']
             and sha(b'\n'.join(rows)+b'\n')==projected.manifest['files'][f]['sha256'],'dual_projection_mutated')
    need(set(projected.files)==set(projected.manifest['files']),'dual_projection_mutated')
    need(all(type(v) is int and v>0 for v in (max_rounds,batch_rows,max_training_per_family))
         and batch_rows<=min(stand.policy.max_batch,128) and max_training_per_family<=min(16,stand.policy.max_batch),'round_limits')
    baseline=stand.active_pin();binary=stand.runtime_sha256;native=RustRuntime(stand.runtime.binary,isolated_environment=True)
    raw_rows=[r.raw for r in corpus.records];original=set(raw_rows)
    all_projected=[x for rows in projected.files.values() for x in rows]
    need(not original.intersection(all_projected) and len(set(all_projected))==len(all_projected),'dual_original_overlap')
    reports=[];prior=None;reason='round_limit'
    def active():
        pin=parser_port.active_parser_pin();rules=parser_port.active_parser_rules()
        need(pin['baseline_pin']==baseline==stand.active_pin() and _binary_digest(native.binary)==binary,'dual_base_changed')
        return pin,rules
    for number in range(1,max_rounds+1):
        pin,current=active()
        got=_preview(native,current,stand.scope,stand.source,raw_rows,batch_rows=batch_rows,active_port=parser_port,expected_pin=pin)
        need(active()==(pin,current),'round_pin_changed')
        if prior is not None:
            need((pin,current,got)==prior,'activation_parity_changed');prior=None
        m=_measure(corpus,got);record={'round':number,'pin':pin,'raw_measurement':m,'learning':None};reports.append(record)
        if m['outcomes']['unique_match']==len(raw_rows):reason='all_rows_unique_match_observed';break
        if number==max_rounds:reason='round_limit';break
        # Shape classifier sees only unresolved TRAIN rows. No holdout
        # feedback oracle participates in selecting the next teaching family.
        avail=Counter()
        for row,lane,res in zip(corpus.records,corpus.lanes,got):
            if lane=='train' and res['outcome']=='unknown_format':
                f=_shape(row.raw)
                if f in projected.files and f in controls.document['families']:avail[f]+=1
        if not avail:reason='no_approved_projected_train_family';break
        chosen=None;teaching=None
        for f in sorted(avail,key=lambda k:(-avail[k],k)):
            values=projected.files[f]
            existing=_preview(native,current,stand.scope,stand.source,values,batch_rows=batch_rows,active_port=parser_port,expected_pin=pin)
            selected=[i for i,x in enumerate(existing) if x['outcome']=='unknown_format'][:max_training_per_family]
            if selected:
                chosen=f;body=b'\n'.join(values)+b'\n'
                teaching=Corpus.from_bytes(body,source=stand.source,expected_sha256=sha(body),salt=corpus.split_salt,
                                            synthetic=True,prior_exposed=range(1,len(values)+1))
                teaching.manifest['approved_projection_sha256']=projected.manifest_sha256
                teaching.manifest['approved_controls_sha256']=controls.sha256
                selected_rows=tuple(teaching.records[i] for i in selected);break
        if chosen is None:reason='no_projected_unknown_teaching';break
        need(all(r.raw not in original for r in selected_rows),'dual_original_overlap')
        obs=_queue(stand,teaching,pin,selected_rows,batch_rows)
        proposal=propose(Teaching(chosen,number,pin,obs[0],1,tuple(r.raw.decode() for r in selected_rows),obs))
        need(active()==(pin,current),'proposer_changed_active_pin')
        record['learning']={'family':chosen,'synthetic_training_queued':len(obs),'candidate':'not_proposed'}
        if proposal is None:reason='no_candidate_progress';break
        new,candidate=_candidate(current,proposal,stand.source);target_family='.'.join(chosen.split('-')[:2])
        candidate_results=_preview(native,new,stand.scope,stand.source,raw_rows,batch_rows=batch_rows)
        safe=all(old==newr if old['outcome']=='unique_match' else
                 (newr['outcome']==old['outcome'] or (old['outcome']=='unknown_format' and newr['outcome']=='unique_match' and family(raw)==target_family))
                 for raw,old,newr in zip(raw_rows,got,candidate_results))
        count,ctrl_ok=_controls_ok(native,current,new,candidate,stand.scope,stand.source,controls.document['families'][chosen],batch_rows)
        progress=sum(1 for lane,old,newr in zip(corpus.lanes,got,candidate_results) if lane=='train' and old['outcome']=='unknown_format' and newr['outcome']=='unique_match')
        record['learning'].update(candidate='rejected',owner_control_count=count,owner_controls_passed=ctrl_ok,corpus_regression_passed=safe,new_train_unique_match_records=progress)
        if not safe or not ctrl_ok:reason='candidate_regression_or_negative';break
        if not progress:reason='no_candidate_progress';break
        next_pin=activate(proposal,pin);need(next_pin!=pin and active()==(next_pin,new),'activation_readback')
        record['learning'].update(candidate='activated',candidate_pin=next_pin);prior=(next_pin,new,candidate_results)
    return {'format':REPORT,'raw_manifest':corpus.manifest,'projection_sha256':projected.manifest_sha256,
            'owner_controls_sha256':controls.sha256,'runtime_baseline_pin':baseline,'runtime_sha256':binary,
            'rounds':reports,'stop_reason':reason,'raw_corpus_rows_ingested':0,'external_model_authority':False,
            'parser_unique_match_is_not_capture_accuracy':True,'normalization_taxonomy_not_measured':True}
