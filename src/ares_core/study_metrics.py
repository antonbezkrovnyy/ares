"""Independent study roster and outcome metrics. No provider or protected material.

The manifest is an OWNER-only preregistration of labels and blind-suite digests.
Public case results carry its digest, never its labels or blind expected values.
"""
from __future__ import annotations

from collections import Counter
from types import MappingProxyType
from uuid import UUID
import re

from .contracts import canonical_json, content_digest
from .contracts_schema import MAX_INT

MANIFEST_VERSION = "ares.synthetic.study.manifest/1"
CASE_VERSION = "ares.synthetic.study.case/1"
SUMMARY_VERSION = "ares.synthetic.study.summary/1"
SCORE_VERSION = "ares.synthetic.study.score/1"
MAX_CASES = 128
PROFILES = MappingProxyType({
    "parser.routed_layout": "parser",
    "parser.value_dispatch_gap": "parser",
    "downstream.normalization-repair": "normalization",
    "downstream.taxonomy-repair": "taxonomy",
    "downstream.normalization-interface-gap": "normalization",
    "downstream.taxonomy-interface-gap": "taxonomy",
    "downstream.normalization-unknown-enum": "normalization",
    "downstream.taxonomy-missing-subject": "taxonomy",
})
STATUSES = frozenset({"complete", "abstained", "failed", "unknown", "not_run"})
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class StudyError(ValueError):
    """Fixed safe failure, not a dump of manifest/result content."""


def _need(ok, reason="study.schema"):
    if not ok:
        raise StudyError(reason)


def _exact(obj, keys):
    _need(type(obj) is dict and set(obj) == set(keys.split()))


def _id(value):
    try:
        return type(value) is str and UUID(value).version == 4 and str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def _digest(value):
    return type(value) is str and bool(_DIGEST.fullmatch(value))


def _count(value, bound=MAX_INT):
    return type(value) is int and 0 <= value <= bound


def _bool(value):
    return type(value) is bool


def _copy(value):
    # Strict restricted canonical JSON; no arbitrary Python values/proxy objects.
    import json
    try:
        return json.loads(canonical_json(value))
    except Exception:
        raise StudyError("study.schema") from None


def validate_manifest(value):
    """Exact owner-supplied roster; labels and controls remain separate from model."""
    m = _copy(value)
    _exact(m, "version cases")
    _need(m["version"] == MANIFEST_VERSION)
    _need(type(m["cases"]) is list and 0 < len(m["cases"]) <= MAX_CASES, "study.roster_limit")
    seen = set()
    for row in m["cases"]:
        _exact(row, "case_id profile domain expected blind_digest")
        _need(_id(row["case_id"]) and row["case_id"] not in seen, "study.case_id")
        _need(type(row["profile"]) is str and row["profile"] in PROFILES
              and row["domain"] == PROFILES[row["profile"]], "study.profile")
        _need(row["expected"] in ("complete", "abstain") and _digest(row["blind_digest"]),
              "study.label_or_control")
        seen.add(row["case_id"])
    return m


def manifest_digest(value):
    return content_digest(validate_manifest(value))


def case_binding(profile, manifest_digest, run_id, case_id, attempt=1):
    """Only opaque case identity, never the independently expected outcome."""
    _need(type(profile) is str and profile in PROFILES, "study.profile")
    _need(_digest(manifest_digest) and _id(run_id) and _id(case_id) and type(attempt) is int and attempt == 1,
          "study.binding")
    return {"profile": profile, "manifest_digest": manifest_digest, "run_id":run_id,
            "case_id":case_id, "attempt":attempt, "domain":PROFILES[profile]}


def _proof(value):
    _exact(value, "kind owner_passed blind_passed blind_digest candidate_digest gate_passed published abstention_digest")
    _need(value["kind"] in ("owner_controls", "owner_abstention", "not_verified"))
    _need(all(_bool(value[k]) for k in ("owner_passed", "blind_passed", "published")))
    _need(value["gate_passed"] is None or _bool(value["gate_passed"]))
    for key in ("blind_digest","candidate_digest","abstention_digest"):
        _need(value[key] is None or _digest(value[key]))
    return value


_USAGE_COUNT = ("model_calls","target_model_calls","prerequisite_model_calls","settled_calls","unsettled_calls",
                "known_settled_input_tokens","known_settled_output_tokens",
                "known_reserved_input_tokens","known_reserved_output_tokens")


def validate_usage(value):
    _exact(value, " ".join((*_USAGE_COUNT, "accounting_complete", "actual_input_tokens", "actual_output_tokens")))
    _need(all(_count(value[k]) for k in _USAGE_COUNT) and _bool(value["accounting_complete"]), "study.usage")
    _need(value["target_model_calls"] + value["prerequisite_model_calls"] == value["model_calls"]
          and value["settled_calls"] + value["unsettled_calls"] <= value["model_calls"], "study.usage")
    for name in ("input","output"):
        actual = value["actual_" + name + "_tokens"]
        known = value["known_settled_" + name + "_tokens"]
        if value["accounting_complete"]:
            _need(value["unsettled_calls"] == 0 and _count(actual) and actual == known, "study.usage")
        else:
            _need(actual is None, "study.usage")
    return value


def validate_case_result(value):
    """Validate actual observed outcome and owner proof, not an expected label."""
    r = _copy(value)
    _exact(r, "version profile manifest_digest run_id case_id attempt domain status proof usage case_elapsed_ms")
    _need(r["version"] == CASE_VERSION)
    binding = case_binding(r["profile"],r["manifest_digest"],r["run_id"],r["case_id"],r["attempt"])
    _need(r["domain"] == binding["domain"] and type(r["status"]) is str and r["status"] in STATUSES,
          "study.scope_or_status")
    p, u = _proof(r["proof"]), validate_usage(r["usage"])
    _need(r["case_elapsed_ms"] is None or _count(r["case_elapsed_ms"], 86_400_000))
    if not u["accounting_complete"]:
        _need(r["status"] == "unknown", "study.unknown_accounting")
    if r["status"] == "complete":
        _need(p["kind"] == "owner_controls" and p["owner_passed"] and p["blind_passed"]
              and p["gate_passed"] is True and _digest(p["blind_digest"])
              and _digest(p["candidate_digest"]) and p["abstention_digest"] is None,
              "study.complete_unproved")
    elif r["status"] == "abstained":
        _need(p["kind"] == "owner_abstention" and p["owner_passed"] and p["blind_passed"]
              and _digest(p["blind_digest"]) and _digest(p["abstention_digest"])
              and p["candidate_digest"] is None and not p["published"]
              and p["gate_passed"] is not True, "study.abstention_unproved")
    elif r["status"] == "not_run":
        _need(all(u[k] == 0 for k in _USAGE_COUNT) and u["accounting_complete"]
              and p["kind"] == "not_verified" and not any(p[k] for k in ("owner_passed","blind_passed","published"))
              and p["gate_passed"] is None and p["candidate_digest"] is None
              and p["abstention_digest"] is None, "study.not_run_has_effect")
    return r


def make_case_result(binding, *, status, proof, usage, case_elapsed_ms=None):
    return validate_case_result({"version":CASE_VERSION, **binding, "status":status,
                                 "proof":proof, "usage":usage, "case_elapsed_ms":case_elapsed_ms})


def _wire_int(n):
    return n if n <= MAX_INT else str(n)


def _results(manifest, results):
    m = validate_manifest(manifest)
    digest = content_digest(m)
    roster = {r["case_id"]:r for r in m["cases"]}
    found, duplicates = {}, 0
    for i, result in enumerate(results, 1):
        _need(i <= 2 * MAX_CASES, "study.roster_limit")
        r = validate_case_result(result)
        case = roster.get(r["case_id"])
        _need(case is not None and r["manifest_digest"] == digest
              and r["profile"] == case["profile"] and r["domain"] == case["domain"], "study.case_binding")
        # A blind check must be tied to the preregistered independent suite,
        # never to the candidate/owner's adaptive training suite.
        proof = r["proof"]
        _need(proof["blind_digest"] is None or proof["blind_digest"] == case["blind_digest"],
              "study.blind_control_binding")
        prev = found.get(r["case_id"])
        if prev is not None:
            _need(content_digest(prev) == content_digest(r), "study.conflicting_case_result")
            duplicates += 1
        else:
            found[r["case_id"]] = r
    return m, digest, found, duplicates


def _usage_summary(rows, denominator):
    values = list(rows)
    result = {k:_wire_int(sum(r["usage"][k] for r in values)) for k in _USAGE_COUNT}
    complete = len(values) == denominator and all(r["usage"]["accounting_complete"] for r in values)
    result.update(accounted_cases=sum(r["usage"]["accounting_complete"] for r in values),
                  complete_for_entire_roster=complete,
                  model_calls_basis="f04_ledger_rows_including_released_not_http_requests")
    for name in ("input","output"):
        result["actual_" + name + "_tokens"] = (
            result["known_settled_" + name + "_tokens"] if complete else None)
    return result


def public_study_summary(manifest, results):
    """Public actual-only roster accounting; never emit independently expected labels."""
    m, digest, found, dup = _results(manifest, results)
    cases = m["cases"]
    actual = [{"case_id":c["case_id"],"profile":c["profile"],"domain":c["domain"],
               "status":found[c["case_id"]]["status"] if c["case_id"] in found else "missing"}
              for c in cases]
    counts = Counter(r["status"] for r in actual)
    return {"version":SUMMARY_VERSION, "manifest_digest":digest, "denominator":len(cases),
            "exact_duplicates_ignored":dup, "observed_statuses":dict(sorted(counts.items())),
            "usage":_usage_summary(found.values(),len(cases)), "cases":actual}


def score_study(manifest, results):
    """OWNER-ONLY scoring against the preregistered labels; all roster cases count.

    This output exposes observed-vs-labelled classification categories and is
    for authorized analysis, not a public CI artifact before research.
    """
    m, digest, found, dup = _results(manifest, results)
    rows, expected_counts = [], Counter()
    for case in m["cases"]:
        expected_counts[case["expected"]] += 1
        actual = found.get(case["case_id"],{}).get("status","missing")
        if actual == "complete":
            classification = "correct_complete" if case["expected"] == "complete" else "false_complete"
        elif actual == "abstained":
            classification = "correct_abstain" if case["expected"] == "abstain" else "unexpected_abstain"
        else:
            classification = actual
        rows.append({"case_id":case["case_id"],"profile":case["profile"],"expected":case["expected"],
                     "observed":actual,"classification":classification})
    counts = Counter(r["classification"] for r in rows)
    n = len(rows)
    correct = counts["correct_complete"] + counts["correct_abstain"]
    groups = {}
    for profile in sorted({r["profile"] for r in rows}):
        subset = [r for r in rows if r["profile"] == profile]
        groups[profile] = {"denominator":len(subset), "classifications":dict(sorted(Counter(
            r["classification"] for r in subset).items()))}
    return {"version":SCORE_VERSION,"manifest_digest":digest,"denominator":n,"exact_duplicates_ignored":dup,
            "classifications":dict(sorted(counts.items())),
            "correctness":{"numerator":correct,"denominator":n},
            "false_complete":{"numerator":counts["false_complete"],"denominator":expected_counts["abstain"]},
            "abstained":{"numerator":counts["correct_abstain"]+counts["unexpected_abstain"],"denominator":n},
            "usage":_usage_summary(found.values(),n),"profiles":groups,"cases":rows}

def results_from_public_traces(manifest, traces):
    """Validated public-only input; distinct snapshots of a case cannot be combined.

    Interrupted traces project an explicit unknown case with captured lower
    bounds. Return case results without independently expected labels.
    """
    from .study_trace import validate_public_study_trace, usage_from_tasks
    m = validate_manifest(manifest)
    digest = content_digest(m)
    roster = {c["case_id"]: c for c in m["cases"]}
    found, task_ids, call_ids = {}, set(), set()
    for n, payload in enumerate(traces, 1):
        _need(n <= 2 * MAX_CASES, "study.roster_limit")
        trace = validate_public_study_trace(payload)
        case = roster.get(trace["case_id"])
        _need(case is not None and trace["manifest_digest"] == digest and
              trace["domain"] == case["domain"] and trace["profile"] == case["profile"],
              "study.case_binding")
        d = content_digest(trace)
        if trace["case_id"] in found:
            _need(found[trace["case_id"]][0] == d, "study.conflicting_case_trace")
            continue
        tasks = [t["task_id"] for t in trace["tasks"] if "task_id" in t]
        calls = [r["call_id"] for t in trace["tasks"] for r in t["turns"] if "call_id" in r]
        _need(not (task_ids & set(tasks) or call_ids & set(calls)), "study.overlapping_traces")
        task_ids.update(tasks)
        call_ids.update(calls)
        r = trace["case_result"]
        if r is None:
            binding = case_binding(trace["profile"], trace["manifest_digest"], trace["run_id"],
                                   trace["case_id"], trace["attempt"])
            r = make_case_result(binding,status="unknown",
                proof={"kind":"not_verified","owner_passed":False,"blind_passed":False,
                       "blind_digest":None,"candidate_digest":None,"gate_passed":None,
                       "published":False,"abstention_digest":None},
                usage=usage_from_tasks(trace["tasks"],trace["domain"],accounting_complete=False))
        found[trace["case_id"]] = d, r
    results = [v[1] for v in found.values()]
    # Confirm expected case/independent proof digest binding before return.
    _results(m,results)
    return results


def score_study_traces(manifest,traces):
    """OWNER ONLY: actual public traces -> independently labelled roster result."""
    return score_study(manifest,results_from_public_traces(manifest,traces))

# Separate owner-only roster envelope. The entire run's independently fixed
# expected labels can be restored after an ephemeral hosted worker disappears.
# A public study artifact must never carry the plaintext manifest.
MANIFEST_ENVELOPE_VERSION = "ares.synthetic.study.manifest.envelope/1"
MANIFEST_OWNER_FILE = "study-manifest-owner.enc.json"
MAX_MANIFEST = 256 * 1024
MAX_MANIFEST_ENVELOPE = 384 * 1024


def _manifest_header(digest, fingerprint):
    _need(_digest(digest) and _digest(fingerprint), "study.manifest_envelope")
    return {"version":MANIFEST_ENVELOPE_VERSION,"manifest_digest":digest,
            "recipient_sha256":fingerprint,"algorithm":"RSA-3072-OAEP-SHA256+AES-256-GCM"}


def seal_study_manifest(manifest,pem,fingerprint):
    """Explicit owner recipient only; no private key or provider material needed."""
    import os,base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from .research_trace import validate_recipient
    m=validate_manifest(manifest);body=canonical_json(m)
    _need(len(body)<=MAX_MANIFEST,"study.roster_limit")
    recipient=validate_recipient(pem,fingerprint)
    header=_manifest_header(content_digest(m),fingerprint)
    session,nonce=AESGCM.generate_key(bit_length=256),os.urandom(12)
    wrapped=recipient.encrypt(session,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    cipher=AESGCM(session).encrypt(nonce,body,canonical_json(header))
    enc=lambda v:base64.b64encode(v).decode("ascii")
    return {"header":header,"wrapped_key":enc(wrapped),"nonce":enc(nonce),"ciphertext":enc(cipher)}


def _manifest_envelope_parts(envelope,digest,fingerprint):
    import base64
    try:
        _need(type(envelope) is dict and set(envelope)=={"header","wrapped_key","nonce","ciphertext"}
              and envelope["header"]==_manifest_header(digest,fingerprint),"study.manifest_envelope")
        parts=[base64.b64decode(envelope[k],validate=True) for k in ("wrapped_key","nonce","ciphertext")]
        _need(len(parts[0])==384 and len(parts[1])==12 and 16<=len(parts[2])<=MAX_MANIFEST+16,"study.manifest_envelope")
        return parts
    except StudyError:
        raise
    except Exception:
        raise StudyError("study.manifest_envelope") from None


def decrypt_study_manifest(envelope,private_key,fingerprint,*,expected_digest):
    """Owner-offline only. Validate authenticated header and recovered roster digest."""
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from .contracts import load_json
    from .research_trace import validate_recipient
    pem=private_key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    validate_recipient(pem,fingerprint)
    wrapped,nonce,cipher=_manifest_envelope_parts(envelope,expected_digest,fingerprint)
    key=private_key.decrypt(wrapped,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
    manifest=validate_manifest(load_json(AESGCM(key).decrypt(nonce,cipher,canonical_json(envelope["header"]))))
    _need(content_digest(manifest)==expected_digest,"study.manifest_envelope")
    return manifest


def prepare_manifest_upload(source,destination,fingerprint,*,expected_digest):
    """Copy one already encrypted exact roster envelope; never read the plaintext roster."""
    import os,stat
    from pathlib import Path
    from .contracts import load_json
    from .research_trace import _atomic
    p=Path(source)/MANIFEST_OWNER_FILE
    fd=os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        _need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<=st.st_size<=MAX_MANIFEST_ENVELOPE,
              "study.manifest_envelope")
        body=f.read(MAX_MANIFEST_ENVELOPE+1)
    _need(len(body)<=MAX_MANIFEST_ENVELOPE,"study.manifest_envelope")
    envelope=load_json(body)
    _manifest_envelope_parts(envelope,expected_digest,fingerprint)
    target=Path(destination)/MANIFEST_OWNER_FILE
    _need(not target.exists(),"study.manifest_envelope")
    _atomic(target,envelope,MAX_MANIFEST_ENVELOPE)
    return True
