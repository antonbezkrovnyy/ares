"""Separate bounded research trace for preregistered synthetic study cases.

Reuse trusted F02/F04/K05 capture, but NOT the archive run projection or owner
envelope header. Labels/manifest content never enter the trace or model.
"""
from __future__ import annotations

import base64
import hashlib
import os
import stat
from pathlib import Path

from .contracts import canonical_json, load_json, content_digest
from .research_trace import (ResearchTrace, _task, _atomic, validate_recipient,
                             MAX_DETAIL,
                             PUBLIC_FILE, OWNER_FILE)
from .study_metrics import (StudyError, case_binding, validate_case_result, validate_usage)

TRACE_VERSION = "ares.synthetic.study.trace/1"
OWNER_EVIDENCE = "owner-evidence"
# Frozen study/1 representation, not F03 or provider-wide limits.
STUDY_V1_TASK_MODELS = 64
STUDY_V1_TASK_TOOLS = 64
MAX_STUDY_TURNS = 192
# Separate study artifact bounds: 192 maximally projected turns + analysis/
# feedback duplication can exceed the smaller archive cap. Decoded envelope
# remains below F01's 8 MiB wire limit. No raw data is permitted at any size.
MAX_PUBLIC = 3 * 1024 * 1024
MAX_PRIVATE = 4 * 1024 * 1024
MAX_ENVELOPE = 6 * 1024 * 1024
_DOMAINS = ("parser","normalization","taxonomy")
_BOUND = ("profile","manifest_digest","run_id","case_id","attempt","domain")
_SUM_KEYS = ("model_calls","target_model_calls","prerequisite_model_calls","settled_calls","unsettled_calls",
             "known_settled_input_tokens","known_settled_output_tokens","known_reserved_input_tokens",
             "known_reserved_output_tokens")


def _need(ok, reason="study_trace.schema"):
    if not ok:
        raise StudyError(reason)


def _binding(obj):
    b = case_binding(obj["profile"],obj["manifest_digest"],obj["run_id"],obj["case_id"],obj["attempt"])
    _need(obj.get("domain") == b["domain"], "study_trace.scope")
    return b


def _allowed(target, domain):
    return domain in _DOMAINS and _DOMAINS.index(domain) <= _DOMAINS.index(target)


def usage_from_tasks(tasks, target_domain, *, accounting_complete=True):
    """Known lower bounds from durable F04 ledger/reservation call rows.

    model_calls includes released/pre-dispatch reservations; it is NOT a
    physical HTTP-attempt count. State settled/unknown does not establish
    that a request reached the endpoint. F03-only intent isn't an F04 row.
    """
    _need(target_domain in _DOMAINS and type(accounting_complete) is bool, "study.usage")
    out = dict.fromkeys(_SUM_KEYS,0)
    complete = accounting_complete
    for task in tasks:
        domain = task["domain"]
        _need(_allowed(target_domain, domain), "study_trace.scope")
        for r in task["turns"]:
            state = r.get("state")
            if state in (None, "intent"):
                # Intent alone has no F04 row. Never invent spend or zero actual.
                complete = False
                continue
            out["model_calls"] += 1
            out["target_model_calls" if domain == target_domain else "prerequisite_model_calls"] += 1
            if "call_id" not in r:
                complete = False
            if state == "settled":
                out["settled_calls"] += 1
                for k in ("input","output"):
                    if "actual_" + k + "_tokens" in r:
                        out["known_settled_" + k + "_tokens"] += r["actual_" + k + "_tokens"]
                    else:
                        complete = False
            elif state != "released":
                out["unsettled_calls"] += 1
                complete = False
            elif any(k in r for k in ("actual_input_tokens","actual_output_tokens","actual_cost")):
                complete = False
            for k in ("input","output"):
                if "reserved_" + k + "_tokens" in r:
                    out["known_reserved_" + k + "_tokens"] += r["reserved_" + k + "_tokens"]
                else:
                    complete = False
        if task.get("trace_status") is not None:
            complete = False
    out["accounting_complete"] = complete
    for k in ("input","output"):
        out["actual_" + k + "_tokens"] = out["known_settled_" + k + "_tokens"] if complete else None
    return validate_usage(out)


def _check_result(result, binding, tasks):
    actual = validate_case_result(result)
    _need(all(actual[k] == v for k,v in binding.items()),"study_trace.scope")
    recorded = usage_from_tasks(tasks,binding["domain"],accounting_complete=actual["usage"]["accounting_complete"])
    stated = actual["usage"]
    if stated["accounting_complete"]:
        _need(recorded == stated, "study_trace.accounting_mismatch")
    else:
        # Incomplete finalization may know additional rows beyond trace capture.
        # It must not erase known receipts or token lower bounds already captured.
        _need(all(stated[k] >= recorded[k] for k in _SUM_KEYS), "study_trace.accounting_mismatch")
    which = {t["domain"]:t for t in tasks}
    target = which.get(binding["domain"])
    if actual["status"] == "complete":
        _need(target is not None and target.get("state") == "SUCCEEDED",
              "study_trace.lifecycle")
    elif actual["status"] == "abstained":
        _need(target is not None and target.get("state") in {"WAIT_INPUT","WAIT_DEPENDENCY","BLOCKED"},
              "study_trace.lifecycle")
    return actual


def public_study_trace_projection(payload):
    """Build only the explicitly bounded public trace shape for a study."""
    try:
        _need(type(payload) is dict and payload.get("version") == TRACE_VERSION)
        binding = _binding(payload)
        raw = payload.get("tasks")
        _need(type(raw) is list and len(raw) <= 3
              and sum(len(t.get("turns", [])) for t in raw) <= MAX_STUDY_TURNS,
              "study_trace.limit")
        names = [t.get("domain") for t in raw]
        _need(len(set(names)) == len(names) and all(_allowed(binding["domain"], n) for n in names),
              "study_trace.scope")
        tasks = [_task(t["domain"],t,OWNER_EVIDENCE) for t in raw]
        task_ids = [t["task_id"] for t in tasks if "task_id" in t]
        call_ids = [r["call_id"] for t in tasks for r in t["turns"] if "call_id" in r]
        _need(len(set(task_ids)) == len(task_ids) and len(set(call_ids)) == len(call_ids),
              "study_trace.overlap")
        result = payload.get("case_result")
        if result is not None:
            result = _check_result(result,binding,tasks)
        return {"version":TRACE_VERSION,**binding,"status":"running" if result is None else "finalized",
                "tasks":tasks,"case_result":result}
    except StudyError:
        raise
    except Exception:
        raise StudyError("study_trace.schema") from None


def validate_public_study_trace(payload):
    projected=public_study_trace_projection(payload)
    try:
        actual=canonical_json(payload)
        _need(len(actual) <= MAX_PUBLIC and canonical_json(projected) == actual,
              "study_trace.not_public")
    except StudyError:
        raise
    except Exception:
        raise StudyError("study_trace.not_public") from None
    return projected


def _header(public, fingerprint):
    return {"version":TRACE_VERSION,"profile":public["profile"],"manifest_digest":public["manifest_digest"],
            "run_id":public["run_id"],"case_id":public["case_id"],"attempt":public["attempt"],
            "algorithm":"RSA-3072-OAEP-SHA256+AES-256-GCM","recipient_sha256":fingerprint,
            "public_sha256":hashlib.sha256(canonical_json(public)).hexdigest()}


def _seal(public, private, key, fingerprint):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    body=canonical_json(private)
    _need(len(body) <= MAX_PRIVATE, "study_trace.limit")
    header=_header(public,fingerprint)
    session,nonce=AESGCM.generate_key(bit_length=256),os.urandom(12)
    wrapped=key.encrypt(session,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    cipher=AESGCM(session).encrypt(nonce,body,canonical_json(header))
    encode=lambda v:base64.b64encode(v).decode("ascii")
    return {"header":header,"wrapped_key":encode(wrapped),"nonce":encode(nonce),"ciphertext":encode(cipher)}


def _decoded(envelope, public, fingerprint):
    _need(type(envelope) is dict and set(envelope)=={"header","wrapped_key","nonce","ciphertext"}
          and envelope["header"]==_header(public,fingerprint),"study_trace.envelope")
    try:
        parts=[base64.b64decode(envelope[k],validate=True) for k in ("wrapped_key","nonce","ciphertext")]
        _need(len(parts[0])==384 and len(parts[1])==12 and 16<=len(parts[2])<=MAX_PRIVATE+16,"study_trace.envelope")
        return parts
    except StudyError:
        raise
    except Exception:
        raise StudyError("study_trace.envelope") from None


def decrypt_study_owner(envelope,public,private_key,fingerprint):
    """Owner-only offline decryption; caller supplies authorized key explicitly."""
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    public=validate_public_study_trace(public)
    pem=private_key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    validate_recipient(pem,fingerprint)
    wrapped,nonce,cipher=_decoded(envelope,public,fingerprint)
    session=private_key.decrypt(wrapped,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    return load_json(AESGCM(session).decrypt(nonce,cipher,canonical_json(envelope["header"])))


class StudyTrace(ResearchTrace):
    """Trusted synthetic capture; one target task and at most each upstream owner."""
    def __init__(self, directory, profile, *, run_id, case_id, manifest_digest, attempt=1,
                 synthetic_authorized=False, public_key=None, fingerprint=None):
        self._binding=case_binding(profile,manifest_digest,run_id,case_id,attempt)
        self._case_result=None
        super().__init__(directory,synthetic_authorized=synthetic_authorized,public_key=public_key,
                         fingerprint=fingerprint)

    def _capture_task_projection(self,name,row):
        # Used by the narrow optional base capture hook; don't apply archive
        # reference-phase acceptance to a separate study.
        return _task(name,row,OWNER_EVIDENCE)

    def capture(self,owner,material,domain,task_ref,route,workflow,gateway):
        _need(self._case_result is None and _allowed(self._binding["domain"],domain.descriptor.domain_id),
              "study_trace.scope")
        return super().capture(owner,material,domain,task_ref,route,workflow,gateway)

    def snapshot(self,journal):
        self._journal=journal
        reported={r.get("domain"):r for r in journal.get("tasks",[]) if isinstance(r,dict)}
        tasks=[]
        for name,t in self._tasks.items():
            r=reported.get(name,{})
            tasks.append({**t,**{k:r[k] for k in ("finish_rejection_history","witness","trace_status") if k in r}})
        public=public_study_trace_projection({"version":TRACE_VERSION,**self._binding,"tasks":tasks,
                                              "case_result":self._case_result})
        if self._key is not None:
            details,budget=[],0
            for task in public["tasks"]:
                for turn in task["turns"]:
                    cid=turn.get("call_id")
                    if cid in self._details:
                        item={"domain":task["domain"],"call_id":cid,"detail":self._details[cid]}
                        size=len(canonical_json(item))
                        if budget+size>MAX_DETAIL:
                            item={"domain":task["domain"],"call_id":cid,"detail_omitted":"size_limit"}
                        else:
                            budget+=size
                        details.append(item)
            private={"version":TRACE_VERSION,"profile":public["profile"],"public":public,
                     "owner_diagnostics":details,
                     "explicit_feedback":[self._feedback[c] for t in public["tasks"] for r in t["turns"]
                                          if (c:=r.get("call_id")) in self._feedback]}
            _atomic(self.directory/OWNER_FILE,_seal(public,private,self._key,self._fingerprint),MAX_ENVELOPE)
        _atomic(self.directory/PUBLIC_FILE,public,MAX_PUBLIC)
        return public

    def finalize(self,case_result):
        public=validate_public_study_trace(_read(self.directory/PUBLIC_FILE,MAX_PUBLIC))
        result=_check_result(case_result,self._binding,public["tasks"])
        _need(self._case_result is None or content_digest(self._case_result)==content_digest(result),
              "study_trace.finalize_conflict")
        self._case_result=result
        return self.snapshot(self._journal)


def _read(path,maximum):
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        _need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<=st.st_size<=maximum,"study_trace.file")
        data=f.read(maximum+1)
    _need(len(data)<=maximum,"study_trace.limit")
    return load_json(data)


def prepare_study_upload(source,destination,fingerprint,*,manifest_digest=None,case_id=None,run_id=None,
                         allow_public_only=False):
    """Strictly copy the two minimized files, not an installation or private DB."""
    source,destination=Path(source),Path(destination)
    public=validate_public_study_trace(_read(source/PUBLIC_FILE,MAX_PUBLIC))
    for key,value in (("manifest_digest",manifest_digest),("case_id",case_id),("run_id",run_id)):
        if value is not None:
            _need(public[key]==value,"study_trace.scope")
    envelope=None
    if fingerprint is not None:
        _need(type(fingerprint) is str and len(fingerprint)==64 and all(c in "0123456789abcdef" for c in fingerprint),
              "study_trace.key")
        try:
            candidate=_read(source/OWNER_FILE,MAX_ENVELOPE)
            _decoded(candidate,public,fingerprint)
            envelope=candidate
        except (ValueError,OSError,TypeError,KeyError):
            if not allow_public_only:
                raise
    else:
        _need(allow_public_only,"study_trace.key")
    destination.mkdir(mode=0o700,parents=False,exist_ok=False)
    _atomic(destination/PUBLIC_FILE,public,MAX_PUBLIC)
    if envelope is not None:
        _atomic(destination/OWNER_FILE,envelope,MAX_ENVELOPE)
    return envelope is not None
