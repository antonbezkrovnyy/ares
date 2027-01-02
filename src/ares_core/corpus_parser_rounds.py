"""Isolated owner-local parser-only corpus replay; no model client or queue bypass.

All corpus rows reach the actual pinned Rust parser preview on every measured
round. Only deduplicated training unknowns enter ordinary F07 intake/K06;
control/holdout rows never become researcher inputs. Capture correctness is a
separate owner validation contract, not inferred from a unique native match.
"""
from __future__ import annotations

from collections import Counter,defaultdict
from tempfile import TemporaryDirectory
from pathlib import Path
import os
from dataclasses import dataclass,field
import re
from typing import Callable

from .contracts import canonical_json,content_digest
from .corpus_benchmark import CORPUS,CORPUS_COMMIT,CISCO,EXPOSED_CISCO_LINES,Record,git,group_split,digest_id,sha,read_corpus
from .compiler import compile_parser_preview
from .domains.rules import RuleSet,ref,token
from .f07_pilot import RustRuntime
from .runtime_stand import RuntimeStand,FORMAT,_binary_digest,_owned_file
from .fixture_ingress import FixtureApproval,FixtureIngress

OUTCOMES=('unique_match','unknown_format','ambiguous_parser','parser_error')
FAMILY=re.compile(rb'%(ASA|PIX)-[0-7]-([0-9]{6}):')
REPORT='ares.corpus.parser-rounds/1'

class ReplayError(ValueError):pass

def need(ok,reason):
    if not ok:raise ReplayError('corpus.parser_rounds.'+reason)

def family(raw):
    matches=FAMILY.findall(raw)
    return matches[0][0].decode('ascii').lower()+'.'+matches[0][1].decode('ascii') if len(matches)==1 else 'unclassified'

@dataclass(frozen=True)
class Corpus:
    source:str
    records:tuple[Record,...]=field(repr=False)
    lanes:tuple[str,...]=field(repr=False)
    manifest:dict
    split_salt:bytes=field(repr=False)
    partition_context:tuple[Record,...]=field(repr=False)

    @classmethod
    def from_bytes(cls,data,*,source,expected_sha256,salt,synthetic,prior_exposed=(),partition_context=None):
        need(type(synthetic) is bool and type(data) is bytes and token(source),'corpus_input')
        need(sha(data)==expected_sha256 and data.endswith(b'\n') and b'\r' not in data,'corpus_digest_or_framing')
        lines=data[:-1].split(b'\n')
        need(all(0<len(x)<=4096 and x.strip() for x in lines),'corpus_record_bounds')
        try:
            for x in lines:x.decode('utf-8','strict')
        except UnicodeError:raise ReplayError('corpus.parser_rounds.corpus_encoding') from None
        name='synthetic-cisco.log' if synthetic else CISCO
        block=4 if len(lines)<=50 else 16
        rows=[Record(name,i+1,x,i+1 in prior_exposed,block) for i,x in enumerate(lines)]
        context=tuple(rows) if partition_context is None else tuple(partition_context)
        if synthetic:need(context==tuple(rows),'synthetic_partition_context')
        else:
            need(partition_context is not None and {r.source for r in context}=={x[0] for x in CORPUS}
                 and tuple(r for r in context if r.source==CISCO)==tuple(rows),'corpus_global_partition_context')
        all_lanes,partition=group_split(context,salt)
        lanes=[s for r,s in zip(context,all_lanes) if r.source==name]
        counts=Counter(lanes)
        manifest={'format':'ares.corpus.parser-manifest/1','classification':'synthetic_fixture' if synthetic else 'owner_local_pinned_corpus',
                  'source':source,'filename':name,'sha256':expected_sha256,'bytes':len(data),
                  'records':len(lines),'unique_exact':len(set(lines)),'duplicates':len(lines)-len(set(lines)),
                  'partition':partition,'partition_scope':'synthetic_source' if synthetic else 'pinned_legacy_all_ten','split_records':{k:counts[k] for k in ('train','control','holdout')}}
        if not synthetic:
            need(expected_sha256==CORPUS[0][2] and set(prior_exposed)==set(EXPOSED_CISCO_LINES),'corpus_pinned_identity')
            manifest.update(legacy_commit=CORPUS_COMMIT,legacy_blob=CORPUS[0][1])
        return cls(source,tuple(rows),tuple(lanes),manifest,salt,context)

def read_cisco(repo,*,source,salt,authorize):
    """Explicit local Git object only. Never fetch data or log row values."""
    need(authorize is True,'corpus_approval')
    name,blob,digest=CORPUS[0]
    spec=f'{CORPUS_COMMIT}:test_data/{name}'
    need(git(repo,'rev-parse',spec).decode().strip()==blob,'corpus_blob')
    body=git(repo,'show',spec);need(sha(body)==digest,'corpus_digest_or_framing')
    # Preserve the authoritative split across all ten exact pinned files,
    # including connected cross-file duplicate groups. The other raw rows
    # are used strictly in-memory for that split, never evaluated or queued.
    all_rows,_=read_corpus(repo)
    return Corpus.from_bytes(body,source=source,expected_sha256=digest,salt=salt,
                             synthetic=False,prior_exposed=EXPOSED_CISCO_LINES,partition_context=all_rows)

def _verify_corpus(corpus):
    m=corpus.manifest;rows=corpus.records;lanes=corpus.lanes
    need(type(m) is dict and m.get('format')=='ares.corpus.parser-manifest/1'
         and m.get('source')==corpus.source and len(rows)==len(lanes)>0,'manifest_shape')
    raw=b'\n'.join(r.raw for r in rows)+b'\n'
    counts=Counter(lanes)
    need(m['records']==len(rows) and m['bytes']==len(raw) and m['sha256']==sha(raw)
         and m['unique_exact']==len({r.raw for r in rows}) and m['duplicates']==len(rows)-m['unique_exact']
         and m['split_records']=={s:counts[s] for s in ('train','control','holdout')}
         and set(lanes)<={'train','control','holdout'},'manifest_integrity')
    context=corpus.partition_context
    if m['classification']=='synthetic_fixture':
        need(context==rows and m['partition_scope']=='synthetic_source','manifest_partition')
    else:
        need(m['partition_scope']=='pinned_legacy_all_ten' and {r.source for r in context}=={x[0] for x in CORPUS}
             and tuple(r for r in context if r.source==CISCO)==rows,'manifest_partition')
    expected_lanes,partition=group_split(context,corpus.split_salt)
    need(tuple(s for r,s in zip(context,expected_lanes) if r.source==m['filename'])==lanes
         and partition==m['partition'],'manifest_partition')
    seen={}
    for i,(r,lane) in enumerate(zip(rows,lanes),1):
        need(r.line==i and r.source==m['filename'] and 0<len(r.raw)<=4096 and
             seen.setdefault(r.raw,lane)==lane and (not r.prior_exposure or lane=='train'),'manifest_partition')
    if m['classification']=='owner_local_pinned_corpus':
        need((m['filename'],m['legacy_commit'],m['legacy_blob'],m['sha256'])==(CISCO,CORPUS_COMMIT,CORPUS[0][1],CORPUS[0][2])
             and {r.line for r in rows if r.prior_exposure}==set(EXPOSED_CISCO_LINES),'manifest_pinned_identity')
    else:need(m['classification']=='synthetic_fixture' and m['filename']=='synthetic-cisco.log','manifest_classification')

@dataclass(frozen=True)
class Teaching:
    family:str
    round_number:int
    pin:dict
    representative_observation_id:str
    representative_attempt:int
    samples:tuple[str,...]=field(repr=False)
    sample_observation_ids:tuple[str,...]=field(repr=False)

@dataclass(frozen=True)
class Proposal:
    """Trusted local lifecycle adapter's exact append-only rules candidate.

    The token refers to its independently owner-validated candidate/operation;
    it is opaque to this replay harness and is never part of report output.
    """
    rules:dict=field(repr=False)
    token:object=field(repr=False,default=None)

def _rules(stand,pin):
    rules=stand.bundles.rules(pin)
    return RuleSet.from_dict(rules).to_dict()

def _preview(native,rules,scope,source,rows,*,batch_rows,active_port=None,expected_pin=None):
    artifact=compile_parser_preview(rules['parsers'],parser_components=rules.get('parser_components'))
    refs=[ref(p) for p in rules['parsers']]
    results=[]
    for start in range(0,len(rows),batch_rows):
        batch=rows[start:start+batch_rows]
        inputs=[{'scope':scope,'source':source,'observation_id':digest_id(canonical_json({'line':start+i,'source':source})),
                 'raw':raw.decode('utf-8','strict')} for i,raw in enumerate(batch)]
        if active_port is None:got=native._call('parse-preview',artifact,inputs)
        else:
            reply=active_port.parse_active(inputs)
            need(type(reply) is dict and reply.get('pin')==expected_pin,'parser_overlay_batch_pin')
            got=reply['rows']
        need(type(got) is list and len(got)==len(inputs),'native_result_count')
        for row in got:
            need(type(row) is dict and row.get('outcome') in OUTCOMES and type(row.get('matched_parsers')) is list
                 and type(row.get('diagnostics')) is list and all(p in refs for p in row['matched_parsers']),'native_result')
            if row['outcome']=='unique_match':
                need(set(row)=={'outcome','matched_parsers','diagnostics','parser','capture_schema','captures'}
                     and row['matched_parsers']==[row['parser']] and type(row['captures']) is dict,'native_unique')
            else:
                need(set(row)=={'outcome','matched_parsers','diagnostics','captures'} and row['captures'] is None,'native_failure')
        results.extend(got)
    return results

def _measure(corpus,results):
    need(len(results)==len(corpus.records),'measurement_count')
    seen={};outcomes=Counter();unique=Counter();splits=defaultdict(Counter);unknown=defaultdict(Counter);unknown_unique=defaultdict(set)
    for row,lane,res in zip(corpus.records,corpus.lanes,results):
        key=row.raw;previous=seen.setdefault(key,res)
        need(previous==res,'exact_duplicate_result_changed')
        outcome=res['outcome'];outcomes[outcome]+=1;splits[lane][outcome]+=1
        if outcome=='unknown_format':
            f=family(key);unknown[f][lane]+=1;unknown_unique[f].add(key)
    unique.update(x['outcome'] for x in seen.values())
    result={'records':len(results),'unique_exact':len(seen),'outcomes':{k:outcomes[k] for k in OUTCOMES},
            'unique_outcomes':{k:unique[k] for k in OUTCOMES},
            'splits':{s:{k:splits[s][k] for k in OUTCOMES} for s in ('train','control','holdout')},
            'unknown_families':{f:{'records':sum(c.values()),'unique_exact':len(unknown_unique[f]),
                                    'split_records':{s:c[s] for s in ('train','control','holdout')}} for f,c in sorted(unknown.items())}}
    return result

def _training(corpus,results,limit):
    groups=defaultdict(dict)
    for row,lane,res in zip(corpus.records,corpus.lanes,results):
        f=family(row.raw)
        if lane=='train' and res['outcome']=='unknown_format' and f!='unclassified':
            groups[f].setdefault(row.raw,row)
    if not groups:return None,()
    target=min(groups,key=lambda f:(-len(groups[f]),f))
    return target,tuple(list(groups[target].values())[:limit])

def _candidate(current,proposal,source):
    need(type(proposal) is Proposal,'candidate_shape')
    new=RuleSet.from_dict(proposal.rules).to_dict()
    oldpar=current['parsers'];fresh=new['parsers']
    need(len(fresh)==len(oldpar)+1 and fresh[:len(oldpar)]==oldpar,'candidate_append_only')
    candidate=fresh[-1];need(candidate['source']==source,'candidate_scope')
    for key in ('normalizers','taxonomies','module_definitions'):
        need(new.get(key)==current.get(key),'candidate_not_parser_only')
    old_components=current.get('parser_components',[]);new_components=new.get('parser_components',[])
    need(new_components[:len(old_components)]==old_components,'candidate_component_regression')
    return new,candidate

def _queue(stand,corpus,pin,rows,batch_rows):
    refs=[]
    baseline=pin.get('baseline_pin',pin)
    need(stand.active_pin()==baseline,'runtime_baseline_changed')
    # Existing owner fixture adapter commits exact synthetic byte/classification
    # manifest before F07 intake. One private synthetic row per stable ID;
    # remove temporary input immediately (F07 retains according to its policy).
    with TemporaryDirectory(prefix='ares-corpus-teaching-') as td:
        folder=Path(td)
        ingress=FixtureIngress(stand.root/'fixture-uploads.db',folder,stand.flow,
                               scope=stand.scope,source=stand.source,operator_id=stand.operator_id)
        for row in rows:
            delivery=digest_id(canonical_json({'purpose':'corpus-parser-teaching/1','manifest':content_digest(corpus.manifest),
                                              'line':row.line,'parser_pin':pin}))
            body=row.raw+b'\n';path=folder/(delivery+'.log')
            fd=_owned_file(path,create=True)
            with os.fdopen(fd,'wb') as f:f.write(body)
            approval=FixtureApproval(stand.scope,stand.source,delivery,stand.operator_id,sha(body),
                                     'synthetic_fixture',True,len(body),1)
            got=ingress.ingest_file(approval,path.name)
            path.unlink()
            need(got['status']=='ingested' and got['acknowledged']==1,'teaching_intake')
            item=got['rows'][0]
            need(item['ack'] and item['attempt']==1 and item['outcome']=='unknown_format' and
                 item['availability']=='retained' and item['bundle_id']==baseline['bundle_id'] and
                 item['artifact_digest']==baseline['artifact_digest'],'teaching_intake')
            refs.append(item['observation_id'])
    for _ in range((len(rows)+batch_rows-1)//batch_rows+1):
        collected=stand.collect(limit=batch_rows)
        if not collected:break
    for oid in refs:
        f=stand.feedback(oid,1)
        need(f['outcome']=='unknown_format' and f['owner_domain']=='parser','teaching_feedback')
    return tuple(refs)

def run_rounds(stand,corpus,*,max_rounds,batch_rows,max_training_per_family,negative_controls,
               propose:Callable|None=None,activate:Callable|None=None,parser_port=None,authorize=False):
    """Trusted isolated experiment host. `activate` must perform its independent
    owner-validation/publication/CAS lifecycle, not blindly admit model output.
    Never pass heldout raw/results or the negative-control oracle to `propose`.
    """
    need(authorize is True and type(stand) is RuntimeStand and stand.format==FORMAT,'isolated_v1_approval')
    need(type(corpus) is Corpus and corpus.source==stand.source,'corpus_scope')
    _verify_corpus(corpus)
    need(all(type(v) is int and v>0 for v in (max_rounds,batch_rows,max_training_per_family)) and
         batch_rows<=min(stand.policy.max_batch,128) and max_training_per_family<=stand.policy.max_batch,'round_limits')
    need((propose is None and activate is None) or (callable(propose) and callable(activate)),'learner_adapter')
    need(type(negative_controls) is tuple and all(type(x) is bytes and 0<len(x)<=stand.policy.max_input_bytes for x in negative_controls),'negative_controls')
    need(not propose or bool(negative_controls),'negative_controls_required')
    raw_rows=[r.raw for r in corpus.records];train={r.raw for r,s in zip(corpus.records,corpus.lanes) if s=='train'}
    need(not train.intersection(negative_controls),'negative_control_exposure')
    need(len(set(negative_controls))==len(negative_controls),'negative_control_duplicate')
    need(not propose or (corpus.manifest['classification']=='synthetic_fixture' and stand.source in ('synthetic.audit','cisco.asa.fixture')),'live_corpus_learning_not_authorized')
    need(all(corpus.manifest['split_records'][s]>0 for s in ('train','control','holdout')) or propose is None,'corpus_three_way_required')
    native=RustRuntime(stand.runtime.binary,isolated_environment=True);binary=stand.runtime_sha256
    baseline=stand.active_pin();need(baseline is not None,'active_pin_required')
    if parser_port is not None:
        need(callable(getattr(parser_port,'active_parser_pin',None)) and
             callable(getattr(parser_port,'active_parser_rules',None)) and
             callable(getattr(parser_port,'parse_active',None)),'parser_overlay_port')
    def active():
        need(stand.active_pin()==baseline,'runtime_baseline_changed')
        if parser_port is None:return baseline,_rules(stand,baseline)
        pin=parser_port.active_parser_pin();rules=parser_port.active_parser_rules()
        need(type(pin) is dict and pin.get('baseline_pin')==baseline,'parser_overlay_pin')
        return pin,rules
    reports=[];prior=None;reason='round_limit'
    for number in range(1,max_rounds+1):
        need(_binary_digest(native.binary)==binary,'binary_changed')
        pin,current=active()
        results=_preview(native,current,stand.scope,stand.source,raw_rows,batch_rows=batch_rows,
                         active_port=parser_port,expected_pin=pin)
        need(active()==(pin,current) and _binary_digest(native.binary)==binary,'round_pin_changed')
        measured=_measure(corpus,results)
        row={'round':number,'pin':pin,'measurement':measured,'learning':None}
        reports.append(row)
        if prior is not None:
            need(pin==prior[0] and current==prior[1] and results==prior[2],'activation_parity_changed')
            prior=None
        if measured['outcomes']['unique_match']==len(raw_rows):reason='all_rows_unique_match_observed';break
        if propose is None:reason='measurement_only';break
        if number==max_rounds:reason='round_limit';break
        target,rows=_training(corpus,results,max_training_per_family)
        if target is None:reason='no_train_unknown_family_remaining';break
        obs=_queue(stand,corpus,pin,rows,batch_rows)
        request=Teaching(target,number,pin,obs[0],1,tuple(r.raw.decode('utf-8') for r in rows),obs)
        row['learning']={'family':target,'unique_training_queued':len(obs),'candidate':'not_proposed'}
        proposal=propose(request)
        need(active()==(pin,current),'proposer_changed_active_pin')
        if proposal is None:reason='no_candidate_progress';break
        new,candidate=_candidate(current,proposal,stand.source)
        candidate_results=_preview(native,new,stand.scope,stand.source,raw_rows,batch_rows=batch_rows)
        # Independent corpus regression. A known row must preserve the exact
        # capture state/path/value, parser ref and diagnostics. Do not equate
        # unknown family codes with a proven positive oracle.
        safe=all(old==newr if old['outcome']=='unique_match' else
                 (newr['outcome']==old['outcome'] or
                  (old['outcome']=='unknown_format' and newr['outcome']=='unique_match' and family(raw)==target))
                 for raw,old,newr in zip(raw_rows,results,candidate_results))
        negatives=_preview(native,current,stand.scope,stand.source,negative_controls,batch_rows=batch_rows)
        after_negatives=_preview(native,new,stand.scope,stand.source,negative_controls,batch_rows=batch_rows)
        sensitive_target=ref(candidate)
        neg_ok=all(old==newr and sensitive_target not in newr['matched_parsers'] for old,newr in zip(negatives,after_negatives))
        progress=sum(1 for lane,old,newr in zip(corpus.lanes,results,candidate_results)
                     if lane=='train' and old['outcome']=='unknown_format' and newr['outcome']=='unique_match')
        row['learning'].update(candidate='rejected',negative_checks=len(negative_controls),negative_checks_passed=neg_ok,
                               corpus_regression_passed=safe,new_train_unique_match_records=progress)
        # No detailed heldout oracle goes back to the proposer. Stop on no
        # progress instead of silently tweaking the same candidate against it.
        if not safe or not neg_ok:reason='candidate_regression_or_negative';break
        if progress==0:reason='no_candidate_progress';break
        need(parser_port is not None,'parser_overlay_required')
        next_pin=activate(proposal,pin)
        need(type(next_pin) is dict and next_pin!=pin and active()==(next_pin,new),'activation_readback')
        need(_binary_digest(native.binary)==binary,'binary_changed')
        row['learning']['candidate']='activated';row['learning']['candidate_pin']=next_pin
        prior=(next_pin,new,candidate_results)
    return {'format':REPORT,'manifest':corpus.manifest,'runtime_sha256':binary,'rounds':reports,'stop_reason':reason,
            'parser_unique_match_is_not_capture_accuracy':True,'normalization_taxonomy_not_measured':True,
            'external_model_client_configured_by_harness':False,'runtime_baseline_pin':baseline,
            'parser_overlay_selected':parser_port is not None}
