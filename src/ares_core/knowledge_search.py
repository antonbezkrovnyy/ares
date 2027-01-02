"""K02: bounded, scoped discovery of published knowledge, never applicability.

The registry session is the only source of candidates. A durable vector cache
is an optional accelerator, not a registry or an authorization service.
"""
from __future__ import annotations

import copy
import http.client
import json
import math
import os
import re
import sqlite3
import socket
import time
import stat
import struct
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import RLock, Timer
from typing import Callable, Protocol
from urllib.parse import urlsplit

from .contracts import canonical_json, content_digest, digest_bytes

MAX_SCAN = 256
MAX_TOP_K = 32
MAX_INDEX = 16                # maximum possible document embedding calls per command
MAX_DIMENSIONS = 4096
MAX_RESPONSE = 256 * 1024
_MAX_ORDINAL = 2**53 - 1
_DOMAINS = ("parser", "normalization", "taxonomy")
_KINDS = ("rule", "component", "capability", "dictionary")
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class SearchError(ValueError):
    """Stable reason; no query, credential, provider message or registry body."""
    def __init__(self, code: str):
        known = {"search.invalid", "search.scope_denied", "embedding.disabled", "embedding.profile_invalid",
                 "embedding.config_invalid", "embedding.profile_changed", "embedding.provider_error",
                 "embedding.invalid_vector", "embedding.stale_document", "embedding.cache_unavailable",
                 "embedding.endpoint_invalid", "embedding.egress_denied", "embedding.credential_unavailable",
                 "embedding.outcome_unknown", "embedding.gateway_denied"}
        self.code = code if type(code) is str and code in known else "search.invalid"
        super().__init__(self.code)


def _require(ok: bool, code: str = "search.invalid") -> None:
    if not ok:
        raise SearchError(code)


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def _text(value, limit, *, empty=False):
    _require(type(value) is str and len(value) <= limit)
    # Local lexical search accepts Unicode; no pasted multi-line records or controls.
    _require(not any(unicodedata.category(ch) in {"Cc", "Cs"} for ch in value))
    value = value.strip()
    _require(empty or bool(value))
    return value


def _fold(value):
    return unicodedata.normalize("NFKC", value).casefold()


def _words(value):
    return set(re.findall(r"[^\W_]+", _fold(value)))


def _tags(values):
    _require(type(values) in (tuple, list) and len(values) <= 24)
    _require(all(type(v) is str and _TOKEN.fullmatch(v) for v in values))
    return frozenset(v.casefold() for v in values)


class PublishedSession(Protocol):
    """Narrow reader port of K01. Principal + scope originate at authenticated ingress."""
    @property
    def scope(self) -> dict: ...
    def snapshot(self) -> int: ...
    def get_metadata(self, ref: dict) -> dict: ...
    def find(self, kind, id, *, domain=None, version=None) -> dict | None: ...
    def list_published(self, *, kind=None, domain=None, after=0, through=None, limit=50) -> list[dict]: ...


@dataclass(frozen=True)
class SearchHit:
    ref: dict
    title: str
    tags: tuple[str, ...]
    method: str
    score: float


@dataclass(frozen=True)
class SearchPage:
    hits: tuple[SearchHit, ...]
    scanned: int                 # authorized published entries inspected, before the tag filter
    through: int                 # reuse with next_after for a stable publication watermark
    next_after: int | None
    matched: int                 # candidate hits before top-k truncation in this page
    unindexed: int = 0           # matching metadata without this exact vector in this page

    @property
    def complete(self):
        """End of registry pagination, NOT semantic coverage or a proof of absence."""
        return self.next_after is None

    @property
    def all_visible_matches_returned(self):
        return self.complete and self.matched == len(self.hits) and self.unindexed == 0


@dataclass(frozen=True)
class IndexPage:
    scanned: int
    written: int
    reused: int
    through: int
    next_after: int | None


@dataclass(frozen=True)
class EmbeddingProfile:
    """Trusted configuration. Rotate revision whenever backend/model weights change."""
    provider: str
    model: str
    revision: str
    dimensions: int

    def __post_init__(self):
        _require(type(self.provider) is str and bool(_TOKEN.fullmatch(self.provider)) and
                 type(self.model) is str and bool(_MODEL.fullmatch(self.model)) and
                 type(self.revision) is str and bool(_TOKEN.fullmatch(self.revision)) and
                 _integer(self.dimensions, 1, MAX_DIMENSIONS), "embedding.profile_invalid")


@dataclass(frozen=True)
class EmbeddingPin:
    """Non-content admission identity. A document and a query are not interchangeable."""
    scope_digest: str
    purpose: str
    ref_digest: str | None       # full scoped exact ref, not just artifact bytes
    text_digest: str             # exact outbound UTF-8 text
    profile: EmbeddingProfile


class EmbeddingPort(Protocol):
    profile: EmbeddingProfile
    def encode(self, pin: EmbeddingPin, text: str) -> list[float] | tuple[float, ...]: ...


def _unit(values, n):
    _require(type(values) in (tuple, list) and len(values) == n and
             all(type(x) in (int, float) for x in values), "embedding.invalid_vector")
    try:
        floats = tuple(map(float, values))
    except (OverflowError, TypeError, ValueError):
        raise SearchError("embedding.invalid_vector") from None
    scale = max(map(abs, floats))
    _require(all(map(math.isfinite, floats)) and scale > 0, "embedding.invalid_vector")
    # Scaling first also handles huge finite and subnormal components.
    scaled = tuple(x / scale for x in floats)
    norm = math.hypot(*scaled)
    return tuple(x / norm for x in scaled)


def _metadata_text(entry):
    """Version the projection; do not add bodies, examples, scope IDs or dependency refs."""
    ref = entry["ref"]
    return canonical_json({"projection": "ares.search-metadata/1", "domain": ref["domain"],
        "kind": ref["kind"], "id": ref["id"], "title": entry["title"],
        "description": entry["description"], "tags": sorted(entry["tags"])}).decode("utf-8")


def _pin(scope, profile, text, ref=None):
    return EmbeddingPin(content_digest(scope), "query" if ref is None else "document",
                        None if ref is None else content_digest(ref),
                        digest_bytes(text.encode("utf-8")), profile)


def _hit(entry, method, score):
    return SearchHit(copy.deepcopy(entry["ref"]), entry["title"], tuple(entry["tags"]), method, score)


def _identity(hit):
    r = hit.ref
    return (r["domain"], r["kind"], r["id"], r["version"], r["digest"])


class SQLiteVectors:
    """Optional restart-safe *derived*, local store. Not an agent-facing search port.

    No global nearest-neighbour query, plaintext metadata/query or raw event.
    Use a private directory and the same access/retention policy as registry data.
    """
    def __init__(self, path: str | Path, *, readonly=False):
        self._lock = RLock()
        self._readonly=readonly
        _require(type(readonly) is bool and (not readonly or str(path)!=":memory:"),"embedding.cache_unavailable")
        if str(path) != ":memory:":
            try:
                flags = (os.O_RDONLY if readonly else os.O_RDWR | os.O_CREAT) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                fd = os.open(path, flags, 0o600)
                try:
                    info = os.fstat(fd)
                    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                             (os.name == "nt" or (info.st_uid == os.getuid() and not info.st_mode & 0o077)),
                             "embedding.cache_unavailable")
                finally:
                    os.close(fd)
            except OSError:
                raise SearchError("embedding.cache_unavailable") from None
        try:
            self._db = sqlite3.connect(Path(path).absolute().as_uri()+"?mode=ro",uri=True,check_same_thread=False) if readonly else sqlite3.connect(path, check_same_thread=False)
        except sqlite3.Error:
            raise SearchError("embedding.cache_unavailable") from None
        if readonly:
            _require(self._db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='k02_vectors_v1'").fetchone() is not None,"embedding.cache_unavailable")
            return
        with self._transaction():
            self._db.execute("""
                CREATE TABLE IF NOT EXISTS k02_vectors_v1 (
                    scope_key TEXT NOT NULL, slot TEXT NOT NULL,
                    provider TEXT NOT NULL, model TEXT NOT NULL, revision TEXT NOT NULL,
                    dimensions INTEGER NOT NULL, artifact_digest TEXT NOT NULL,
                    text_digest TEXT NOT NULL, vector_digest TEXT NOT NULL, vector BLOB NOT NULL,
                    PRIMARY KEY(scope_key,slot,provider,model,revision,dimensions)
                ) WITHOUT ROWID""")

    @contextmanager
    def _transaction(self):
        with self._lock:
            try:
                with self._db:
                    yield
            except sqlite3.Error:
                raise SearchError("embedding.cache_unavailable") from None

    def close(self):
        with self._lock:
            self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @staticmethod
    def _key(ref, pin):
        p = pin.profile
        # Multiple *published versions* may coexist. A ref with a changed digest
        # at the identical logical version can never pick up its predecessor's vector.
        slot = content_digest([ref["domain"], ref["kind"], ref["id"], ref["version"]])
        return (pin.scope_digest, slot, p.provider, p.model, p.revision, p.dimensions)

    def _get(self, ref, pin):
        with self._transaction():
            row = self._db.execute("""
                SELECT vector_digest,vector FROM k02_vectors_v1
                WHERE scope_key=? AND slot=? AND provider=? AND model=? AND revision=?
                  AND dimensions=? AND artifact_digest=? AND text_digest=? AND length(vector)=?""",
                (*self._key(ref, pin), ref["digest"], pin.text_digest, 8 * pin.profile.dimensions)).fetchone()
        if row is None:
            return None
        checksum, blob = row
        n = pin.profile.dimensions
        # A damaged row is a cache miss, not a candidate, and can be explicitly rebuilt.
        if type(blob) is not bytes or len(blob) != 8 * n or checksum != digest_bytes(blob):
            return None
        values = struct.unpack(f"<{n}d", blob)
        return values if math.isclose(math.hypot(*values), 1, rel_tol=1e-12) else None

    def _put(self, ref, pin, unit):
        blob = struct.pack(f"<{pin.profile.dimensions}d", *unit)
        with self._transaction():
            self._db.execute("""INSERT INTO k02_vectors_v1 VALUES (?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(scope_key,slot,provider,model,revision,dimensions) DO UPDATE SET
                 artifact_digest=excluded.artifact_digest, text_digest=excluded.text_digest,
                 vector_digest=excluded.vector_digest, vector=excluded.vector""",
                (*self._key(ref, pin), ref["digest"], pin.text_digest, digest_bytes(blob), blob))


class KnowledgeSearch:
    """Common read-only port for domain agents. No credentials or query-selected tenant.

    index() separately fills an optional accelerator: no implicit indexing, network,
    publication, validation or activation when running an exact/lexical lookup.
    """
    def __init__(self, session: PublishedSession, *, vectors: SQLiteVectors | None = None,
                 embedder: EmbeddingPort | None = None, profile: EmbeddingProfile | None = None):
        _require((vectors is None) == (embedder is None and profile is None), "embedding.config_invalid")
        _require(embedder is None or profile is None or profile == embedder.profile, "embedding.profile_invalid")
        self._session = session
        self._vectors = vectors
        self._embedder = embedder
        self._profile = profile if embedder is None else embedder.profile
        _require(vectors is None or type(self._profile) is EmbeddingProfile, "embedding.profile_invalid")

    def _metadata(self, ref):
        item = self._session.get_metadata(ref)
        _require(item["ref"] == ref and ref["scope"] == self._session.scope, "search.scope_denied")
        return item

    def exact(self, ref: dict) -> SearchHit:
        """Require an exact version AND digest; never silently resolve 'latest'."""
        return _hit(self._metadata(ref), "exact", 1.0)

    def exact_version(self, *, kind, domain, id, version) -> SearchHit | None:
        """Discover the pin by exact identity and semantic version, not a moving head."""
        _require(type(version) is str and bool(version) and domain in _DOMAINS and kind in _KINDS)
        item = self._session.find(kind, id, domain=domain, version=version)
        return None if item is None else self.exact(item["ref"])

    def _scan(self, kind, domain, tags, after, through, scan_limit):
        _require(kind is None or kind in _KINDS)
        _require(domain is None or domain in _DOMAINS)
        _require(_integer(after, 0, _MAX_ORDINAL) and _integer(scan_limit, 1, MAX_SCAN))
        wanted = _tags(tags)
        current = self._session.snapshot()
        through = current if through is None else through
        _require(_integer(through, 0, current))
        rows = []
        cursor = after
        # One authorized lookahead disambiguates a full final page. The cursor
        # advances for every authorized row, even when tag filters do not match.
        while len(rows) <= scan_limit:
            take = min(128, scan_limit + 1 - len(rows))
            batch = self._session.list_published(kind=kind, domain=domain, after=cursor,
                                                 through=through, limit=take)
            _require(all(e["ref"]["scope"] == self._session.scope for e in batch), "search.scope_denied")
            rows.extend(batch)
            if len(batch) < take or len(rows) > scan_limit:
                break
            cursor = batch[-1]["ordinal"]
        next_after = rows[scan_limit - 1]["ordinal"] if len(rows) > scan_limit else None
        page = rows[:scan_limit]
        return ([e for e in page if wanted <= _tags(e["tags"])], len(page), through, next_after)

    def _rank(self, hits, top_k):
        _require(_integer(top_k, 1, MAX_TOP_K))
        hits.sort(key=lambda h: (-h.score, _identity(h)))
        # Re-read current authority even for a pinned snapshot. This does not keep
        # grants alive: a later read of the content must still go through K01.
        return tuple(_hit(self._metadata(h.ref), h.method, h.score) for h in hits[:top_k])

    def keyword(self, query="", *, kind=None, domain=None, tags=(), top_k=8, after=0,
                scan_limit=64, through=None) -> SearchPage:
        q = _text(query, 512, empty=True)
        _require(_integer(top_k, 1, MAX_TOP_K))
        terms = _words(q)
        _require(bool(terms) if q else (kind is not None or domain is not None or bool(tags)))
        rows, scanned, through, cursor = self._scan(kind, domain, tags, after, through, scan_limit)
        hits = []
        for e in rows:
            if not terms:
                hits.append(_hit(e, "metadata", 1.0))
                continue
            r = e["ref"]
            labels = [r["id"], r["domain"], r["kind"], e["title"], *e["tags"]]
            primary = _words(" ".join(labels))
            overlap = terms & (primary | _words(e["description"]))
            if overlap:
                # Favor ID/title/tag hits over incidental description matches.
                score = (0.75 * len(overlap) + 0.20 * len(terms & primary)) / len(terms)
                score += 0.05 * any(_fold(q) == _fold(v) for v in labels)
                hits.append(_hit(e, "keyword", score))
        return SearchPage(self._rank(hits, top_k), scanned, through, cursor, len(hits))

    def _enabled(self, *, encode=False):
        _require(self._vectors is not None and (not encode or self._embedder is not None), "embedding.disabled")
        _require(self._embedder is None or self._embedder.profile == self._profile, "embedding.profile_changed")
        return self._profile

    def query_pin(self, query) -> EmbeddingPin:
        """For trusted local preparation of an explicitly authorized synthetic query."""
        return _pin(self._session.scope, self._enabled(), _text(query, 512))

    def _document(self, entry):
        text = _metadata_text(entry)
        pin = _pin(self._session.scope, self._enabled(), text, entry["ref"])
        return pin, text

    def document_pin(self, ref) -> EmbeddingPin:
        """Pin the exact projection locally without exposing it to a provider."""
        return self._document(self._metadata(ref))[0]

    def _encode(self, pin, text, authorized):
        # Providers capable of external I/O must honor this guard immediately
        # before dispatch, including after a budget/slot wait inside their gate.
        def current():
            try:
                return authorized() is True and self._enabled(encode=True) == pin.profile
            except Exception:
                return False
        try:
            checked = getattr(self._embedder, "encode_checked", None)
            if checked is not None:
                vec = checked(pin, text, current)
            else:  # strictly local provider; no delayed/hidden external I/O
                _require(current(), "embedding.egress_denied")
                vec = self._embedder.encode(pin, text)
        except SearchError:
            raise
        except Exception:
            raise SearchError("embedding.provider_error") from None
        return _unit(vec, pin.profile.dimensions)

    def index(self, *, kind=None, domain=None, tags=(), after=0, scan_limit=MAX_INDEX,
              through=None) -> IndexPage:
        self._enabled(encode=True)
        _require(_integer(scan_limit, 1, MAX_INDEX))
        rows, scanned, through, cursor = self._scan(kind, domain, tags, after, through, scan_limit)
        reused = written = 0
        for listed in rows:
            e = self._metadata(listed["ref"])
            pin, text = self._document(e)
            if self._vectors._get(e["ref"], pin) is not None:
                reused += 1
                continue
            unit = self._encode(pin, text, lambda: self._document(self._metadata(e["ref"]))[0] == pin)
            # Public membership is not a grant; recheck before persisting the result.
            current = self._metadata(e["ref"])
            _require(self._document(current)[0] == pin, "embedding.stale_document")
            self._vectors._put(e["ref"], pin, unit)
            written += 1
        return IndexPage(scanned, written, reused, through, cursor)

    def semantic(self, query, *, kind=None, domain=None, tags=(), top_k=8, after=0,
                 scan_limit=64, through=None) -> SearchPage:
        self._enabled(encode=True)
        q = _text(query, 512)
        def query_for(first_ref):
            return self._encode(self.query_pin(q), q, lambda: self._metadata(first_ref)["ref"] == first_ref)
        return self._semantic_page(query_for, kind, domain, tags, top_k, after, scan_limit, through)

    def semantic_by_vector(self, query, pin, vector, *, kind=None, domain=None, tags=(), top_k=8,
                           after=0, scan_limit=64, through=None) -> SearchPage:
        """Offline agent read: a trusted owner binds a precomputed query vector, not wire arguments.

        A pin binds intent/profile, not honesty/quality of the vector's producer.
        Agents should see only a task-bound query handle, not coordinates to supply.
        """
        _require(type(pin) is EmbeddingPin and pin == self.query_pin(query), "embedding.egress_denied")
        unit = _unit(vector, pin.profile.dimensions)
        return self._semantic_page(lambda _: unit, kind, domain, tags, top_k, after, scan_limit, through)

    def _semantic_page(self, query_vector_or_call, kind, domain, tags, top_k, after, scan_limit, through):
        _require(_integer(top_k, 1, MAX_TOP_K))
        rows, scanned, through, cursor = self._scan(kind, domain, tags, after, through, scan_limit)
        indexed = []
        for e in rows:
            pin, _ = self._document(e)
            v = self._vectors._get(e["ref"], pin)
            if v is not None:
                indexed.append((e, v))
        hits = []
        if indexed:  # no candidate to compare: no query embedding dispatch
            query_vector = query_vector_or_call(indexed[0][0]["ref"])
            for e, v in indexed:
                cosine = math.fsum(a * b for a, b in zip(query_vector, v, strict=True))
                hits.append(_hit(e, "semantic", max(-1.0, min(cosine, 1.0))))
        return SearchPage(self._rank(hits, top_k), scanned, through, cursor, len(hits), len(rows) - len(indexed))


@dataclass(frozen=True, repr=False)
class EmbeddingReceipt:
    """Only the trusted gateway sees usage; a known charge can have an invalid vector."""
    vector: tuple[float, ...] | None
    input_tokens: int
    total_tokens: int


EmbeddingGate = Callable[[EmbeddingPin, Callable[[], EmbeddingReceipt]], EmbeddingReceipt]


def _json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


# Closed diagnostic projection only. Never return response field names outside
# the allowlists, arbitrary text, token values, vectors or provider error body.
EMBEDDING_REQUEST_EXPLICIT='openai-explicit-v1'
EMBEDDING_REQUEST_NEURALDEEP_MINIMAL='neuraldeep-documented-minimal-v1'
NEURALDEEP_MINIMAL_REVISION='neuraldeep-minimal-2560-v2'

def embedding_wire_body(profile,text,request_shape):
    _require(request_shape in (EMBEDDING_REQUEST_EXPLICIT,EMBEDDING_REQUEST_NEURALDEEP_MINIMAL),'embedding.config_invalid')
    payload={'model':profile.model,'input':[text]}
    if request_shape==EMBEDDING_REQUEST_EXPLICIT:payload.update(dimensions=profile.dimensions,encoding_format='float')
    return canonical_json(payload)
_PROTOCOL_TOP_FIELDS=frozenset(('object','data','model','usage','error','id','created'))
_PROTOCOL_USAGE_FIELDS=frozenset(('prompt_tokens','total_tokens','completion_tokens','input_tokens','output_tokens','prompt_tokens_details','completion_tokens_details','input_tokens_details','output_tokens_details'))

def _embedding_protocol_report(profile,request_shape=EMBEDDING_REQUEST_EXPLICIT):
    return {'request_shape':request_shape,'request_started':False,'http_status':None,'window_code':None,'body_complete':False,'json_decode_valid':False,
            'top_level_fields':[],'top_level_unknown_count':0,'usage_fields':[],'usage_unknown_count':0,
            'returned_count':None,'returned_dimension':None,'finite_numeric':False,'nonzero_vector':False,
            'model_exact':False,'index_exact':False,'strict_usage_decode':False,'strict_receipt_decode':False,'strict_vector_decode':False,'strict_decode':False}

def _observe_embedding_shape(report,data,profile):
    report['json_decode_valid']=True
    if type(data) is not dict:return
    report['top_level_fields']=sorted(set(data)&_PROTOCOL_TOP_FIELDS);report['top_level_unknown_count']=len(set(data)-_PROTOCOL_TOP_FIELDS)
    usage=data.get('usage')
    if type(usage) is dict:
        report['usage_fields']=sorted(set(usage)&_PROTOCOL_USAGE_FIELDS);report['usage_unknown_count']=len(set(usage)-_PROTOCOL_USAGE_FIELDS)
        tin,total=usage.get('prompt_tokens'),usage.get('total_tokens')
        report['strict_usage_decode']=_integer(tin,0,2**53-1) and _integer(total,tin,2**53-1)
    report['model_exact']=data.get('model')==profile.model
    report['strict_receipt_decode']=report['model_exact'] and report['strict_usage_decode']
    rows=data.get('data')
    if type(rows) is not list:return
    report['returned_count']=len(rows)
    if len(rows)!=1 or type(rows[0]) is not dict:return
    item=rows[0];report['index_exact']=_integer(item.get('index'),0,0);vector=item.get('embedding')
    if type(vector) is list:
        report['returned_dimension']=len(vector)
        try:report['finite_numeric']=bool(vector) and all(type(x) in (int,float) and math.isfinite(float(x)) for x in vector)
        except (OverflowError,TypeError,ValueError):pass
        report['nonzero_vector']=report['finite_numeric'] and any(x!=0 for x in vector)
        try:
            if report['index_exact']:_unit(vector,profile.dimensions);report['strict_vector_decode']=True
        except SearchError:pass
    report['strict_decode']=report['strict_receipt_decode'] and report['strict_vector_decode']


class ProtectedHTTPEmbeddings:
    """Optional one-input OpenAI-compatible transport, NOT a policy/budget gateway.

    A trusted composition, never a task/model, supplies endpoint, env variable name,
    exact approved synthetic material *for this route*, and a synchronous gateway.
    No gates/attestations/keys are installed automatically, and no retry or fallback.
    """
    def __init__(self, profile: EmbeddingProfile, *, endpoint: str, api_key_env: str,
                 gateway: EmbeddingGate | None = None, timeout_seconds: float = 10,
                 credential_reader=None, global_only=False, protocol_observer=None, request_shape=EMBEDDING_REQUEST_EXPLICIT):
        _require(type(profile) is EmbeddingProfile and (gateway is None or callable(gateway)),
                 "embedding.config_invalid")
        _require(type(endpoint) is str and 1 <= len(endpoint) <= 2048 and
                 all(32 < ord(ch) < 127 for ch in endpoint) and "\\" not in endpoint,
                 "embedding.endpoint_invalid")
        try:
            u = urlsplit(endpoint)
            host, port = u.hostname, u.port
            _require(u.scheme == "https" and bool(host) and not ("?" in endpoint or "#" in endpoint)
                     and u.username is None and u.password is None and
                     bool(re.fullmatch(r"/(?:[A-Za-z0-9._~-]+/)*embeddings", u.path)) and
                     not any(s in {".", ".."} for s in u.path.split("/")) and
                     (port is None or 1 <= port <= 65535), "embedding.endpoint_invalid")
        except ValueError:
            raise SearchError("embedding.endpoint_invalid") from None
        _require(type(api_key_env) is str and bool(re.fullmatch(r"[A-Z_][A-Z0-9_]{0,95}", api_key_env))
                 and type(timeout_seconds) in (int, float) and 0 < timeout_seconds <= 30,
                 "embedding.config_invalid")
        self._profile = profile
        self._host, self._port, self._path = host, port, u.path
        _require((credential_reader is None or callable(credential_reader)) and type(global_only) is bool and (protocol_observer is None or callable(protocol_observer)),
                 "embedding.config_invalid")
        self._env, self._timeout, self._gate = api_key_env, timeout_seconds, gateway
        self._credential_reader, self._global_only = credential_reader, global_only
        # The documented minimal wire profile was independently observed
        # returning a strict 2560-dimensional response. Production requires
        # a separately versioned profile; legacy explicit caches stay distinct.
        _require(request_shape in (EMBEDDING_REQUEST_EXPLICIT,EMBEDDING_REQUEST_NEURALDEEP_MINIMAL),'embedding.config_invalid')
        if request_shape==EMBEDDING_REQUEST_NEURALDEEP_MINIMAL:
            diagnostic=protocol_observer is not None and credential_reader is not None
            deployed=profile.revision==NEURALDEEP_MINIMAL_REVISION and (credential_reader is not None or gateway is None)
            _require(endpoint=='https://api.neuraldeep.ru/v1/embeddings' and profile.model=='qwen3-embedding-4b' and profile.dimensions==2560 and global_only and (diagnostic or deployed),'embedding.config_invalid')
        self._protocol_observer = protocol_observer
        self._request_shape = request_shape
        self._allowed: set[EmbeddingPin] = set()
        self._lock = RLock()

    @property
    def profile(self):
        return self._profile

    def approve_synthetic(self, pin: EmbeddingPin, *, confirmed_synthetic: bool = False):
        """Trusted setup only. Merely being readable metadata is not egress approval."""
        _require(confirmed_synthetic is True,"embedding.egress_denied")
        self._approve_pin(pin)

    def approve_live_query(self,pin,*,authorize_live=False):
        _require(authorize_live is True and self._credential_reader is not None and self._global_only and
                 type(pin) is EmbeddingPin and pin.purpose=="query","embedding.egress_denied")
        self._approve_pin(pin)

    def approve_live_document(self,pin,*,authorize_live_metadata=False):
        _require(authorize_live_metadata is True and self._credential_reader is not None and self._global_only and
                 type(pin) is EmbeddingPin and pin.purpose=="document","embedding.egress_denied")
        self._approve_pin(pin)

    def _approve_pin(self,pin):
        _require(type(pin) is EmbeddingPin and
                 pin.profile == self.profile and pin.purpose in {"query", "document"} and
                 type(pin.scope_digest) is str and bool(_DIGEST.fullmatch(pin.scope_digest)) and
                 type(pin.text_digest) is str and bool(_DIGEST.fullmatch(pin.text_digest)) and
                 ((pin.ref_digest is None and pin.purpose == "query") or
                  (pin.purpose == "document" and type(pin.ref_digest) is str and
                   bool(_DIGEST.fullmatch(pin.ref_digest)))), "embedding.egress_denied")
        with self._lock:
            self._allowed.add(pin)

    def revoke(self, pin: EmbeddingPin):
        with self._lock:
            self._allowed.discard(pin)

    def _credential(self):
        try:
            key = self._credential_reader() if self._credential_reader is not None else os.environ.get(self._env)
            _require(type(key) is str and 0 < len(key) <= 4096 and all(32 < ord(c) < 127 for c in key),
                     "embedding.credential_unavailable")
            return key
        except Exception:
            raise SearchError("embedding.credential_unavailable") from None

    def _post(self, text, key, current):
        conn = reply = timer = None
        report = _embedding_protocol_report(self.profile,self._request_shape) if self._protocol_observer is not None else None
        deadline = time.monotonic() + self._timeout
        def remaining():
            left = deadline - time.monotonic()
            _require(left > 0, "embedding.outcome_unknown")
            return left
        try:
            # No proxy discovery, redirects, application retries, query logging or arbitrary URL.
            conn = http.client.HTTPSConnection(self._host, port=self._port, timeout=self._timeout)
            if self._global_only:
                from .provider_https_transport import _global_connect
                conn._create_connection = lambda *_a, **_kw: _global_connect(self._host, self._port or 443, deadline)
            body=embedding_wire_body(self.profile,text,self._request_shape)
            # DNS/TLS may have taken time. Recheck before sending ANY credential or
            # input; no retry. A socket idle timeout alone does not bound drip-fed
            # bodies, chunk trailers or response headers.
            conn.connect()
            sock = conn.sock
            def interrupt():
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            timer = Timer(remaining(), interrupt)
            timer.daemon = True
            timer.start()
            _require(current() is True, "embedding.egress_denied")
            sock.settimeout(remaining())
            if report is not None:report['request_started']=True
            conn.request("POST", self._path, body, {"Authorization": "Bearer " + key,
                         "Content-Type": "application/json", "Accept": "application/json"})
            sock.settimeout(remaining())
            reply = conn.getresponse()
            if report is not None:
                if _integer(reply.status,100,599):report['http_status']=reply.status
                try:
                    window=reply.getheader('X-Window')
                    if window in ('vector-payload','vector-inflight','free-model','vector','wallet-empty'):report['window_code']=window
                except Exception:pass
            if report is None:_require(reply.status == 200, "embedding.outcome_unknown")
            raw = bytearray()
            while True:
                left = remaining()
                if sock.fileno() >= 0:  # http.client may close at the exact end of a fixed-length body
                    sock.settimeout(left)
                chunk = reply.read1(min(16 * 1024, MAX_RESPONSE + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
                _require(len(raw) <= MAX_RESPONSE, "embedding.outcome_unknown")
            remaining()
            _require(reply.length in (None, 0), "embedding.outcome_unknown")
            if report is not None:report['body_complete']=True
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_json_pairs)
            if report is not None:_observe_embedding_shape(report,data,self.profile)
            _require(reply.status == 200, "embedding.outcome_unknown")
            _require(data["model"] == self.profile.model, "embedding.outcome_unknown")
            usage = data["usage"]
            tin, total = usage["prompt_tokens"], usage["total_tokens"]
            _require(_integer(tin, 0, 2**53-1) and _integer(total, tin, 2**53-1),
                     "embedding.outcome_unknown")
            # Let the gateway settle a known charge even if the only output is invalid.
            v = None
            rows = data.get("data")
            if (type(rows) is list and len(rows) == 1 and type(rows[0]) is dict and
                    _integer(rows[0].get("index"), 0, 0)):
                try:
                    v = _unit(rows[0].get("embedding"), self.profile.dimensions)
                except SearchError:
                    pass
            return EmbeddingReceipt(v, tin, total)
        except Exception:
            # Unknown after possible dispatch: the gate must reconcile; never retry here.
            raise SearchError("embedding.outcome_unknown") from None
        finally:
            if report is not None:
                try:self._protocol_observer(report)
                except Exception:pass  # Diagnostic observer cannot change transport authority/outcome.
            if timer is not None:
                timer.cancel()
            if reply is not None:
                reply.close()
            if conn is not None:
                conn.close()

    def encode(self, pin, text):
        # Standalone trusted transport: use only separately provisioned synthetic
        # material. KnowledgeSearch supplies a live registry check via encode_checked.
        return self.encode_checked(pin, text, lambda: True)

    def encode_checked(self, pin, text, current):
        _require(callable(current) and type(pin) is EmbeddingPin and pin.profile == self.profile and
                 type(text) is str and len(text) <= 8192 and
                 digest_bytes(text.encode("utf-8")) == pin.text_digest, "embedding.egress_denied")
        with self._lock:
            _require(self._gate is not None and pin in self._allowed, "embedding.egress_denied")
        open_call, used = True, False

        def send_once():
            nonlocal used
            with self._lock:
                _require(open_call and not used and pin in self._allowed and current() is True,
                         "embedding.egress_denied")
                # Env is read only after both authorization checks. No client-supplied
                # key, environment fallback, key in a DB, exception, or stored config.
                key = self._credential()
                used = True
            def still_allowed():
                with self._lock:
                    return open_call and pin in self._allowed and current() is True and self._credential() == key
            return self._post(text, key, still_allowed)

        try:
            result = self._gate(pin, send_once)
            _require(type(result) is EmbeddingReceipt and result.vector is not None, "embedding.invalid_vector")
            return _unit(result.vector, self.profile.dimensions)
        except SearchError:
            raise
        except Exception:
            raise SearchError("embedding.gateway_denied") from None
        finally:
            with self._lock:
                open_call = False
