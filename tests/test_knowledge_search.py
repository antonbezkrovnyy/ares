"""K02 using the actual K01 publication/ACL authority and synthetic data only."""
from dataclasses import replace
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from ares_core.contracts import content_digest
from ares_core.domains import demo_scope
from ares_core.knowledge_registry import KnowledgeError, KnowledgeRegistry
from ares_core.knowledge_search import (
    EmbeddingProfile, KnowledgeSearch, ProtectedHTTPEmbeddings, MAX_SCAN, MAX_TOP_K, SQLiteVectors, SearchError,
)


def catalog_gate(ctx):
    # Narrow independent validator for this synthetic catalog fixture, not a rule publisher.
    valid = ctx["candidate"]["content"].get("type") in {"string", "bytes", "timestamp"}
    return {"passed": valid, "validator": "type-fixture/1", "policy": "local-fixture/1",
            "checks": dict.fromkeys(("positive", "negative", "boundary", "regression"), valid)}


class ControlledVectors:
    """A geometry fixture, not evidence of a real embedding model's accuracy."""
    def __init__(self, profile=None):
        self.profile = profile or EmbeddingProfile("local-fixture", "fixed-vectors", "v1", 3)
        self.calls = []
        self.hook = None

    def encode(self, pin, text):
        self.calls.append((pin, text))
        if self.hook:
            return self.hook(pin, text)
        i = 0 if ("clock" in text.casefold() or "когда" in text.casefold()) else 1
        v = [0.0] * self.profile.dimensions
        v[i] = 4.0
        return v


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "vectors.sqlite"
        self.a = demo_scope()
        self.b = dict(self.a, tenant_id="00000000-0000-4000-8000-000000000025")
        self.hidden = set()
        self.policy_reads = []

        def policy(principal, action, target):
            if principal["principal_id"] == "client":
                self.policy_reads.append(action)
                return not (action == "metadata.read" and target and target["id"] in self.hidden)
            return True
        self.registry = KnowledgeRegistry(":memory:", gate=catalog_gate, policy=policy)
        self.addCleanup(self.registry.close)
        self.client = self.registry.session(self.a, "client")
        self.vectors = SQLiteVectors(self.path)
        self.addCleanup(self.vectors.close)
        self.encoder = ControlledVectors()
        self.search = KnowledgeSearch(self.client, vectors=self.vectors, embedder=self.encoder)
        self.seq = 0

    def record(self, id, *, scope=None, domain="parser", kind="component", title="Clock conversion",
               description="Метка времени", tags=("telemetry",), typ="timestamp", publish=True,
               registry=None, version="1.0.0", previous=None):
        r = self.registry if registry is None else registry
        owner = r.session(self.a if scope is None else scope, "domain-owner", roles=("owner",), domain=domain)
        self.seq += 1
        ref = owner.stage(kind=kind, id=id, version=version, title=title, description=description, tags=tags,
                          content={"type": typ, "private-example": "PRIVATE_BODY_SENTINEL"},
                          operation_id=f"stage-{self.seq}")
        if publish:
            owner.publish(ref, expected_head=previous, operation_id=f"publish-{self.seq}")
        return ref

    def test_metadata_and_exact_are_no_model_no_material_reads(self):
        v1 = self.record("format.one")
        v2 = self.record("format.one", version="1.1.0", previous=v1)
        self.record("unpublished", publish=False)
        outsider = self.record("foreign", scope=self.b)
        plain = KnowledgeSearch(self.client)
        self.assertEqual(plain.exact(v1).ref, v1)
        self.assertEqual(plain.exact(v2).ref, v2)
        with self.assertRaisesRegex(KnowledgeError, "knowledge.denied"):
            plain.exact(outsider)
        with self.assertRaises(KnowledgeError):
            plain.exact(dict(v1, digest="0"*64))
        with self.assertRaises(KnowledgeError):
            plain.exact({k: v for k, v in v1.items() if k != "version"})
        page = plain.keyword("МЕТКА")
        self.assertEqual([h.ref for h in page.hits], [v1, v2])
        self.assertEqual(plain.keyword("PRIVATE_BODY_SENTINEL").hits, ())
        self.assertNotIn("content.read", self.policy_reads)
        self.assertNotIn("evidence.read", self.policy_reads)
        with self.assertRaisesRegex(KnowledgeError, "knowledge.denied"):
            self.client.read(v1)
        with self.assertRaisesRegex(SearchError, "embedding.disabled"):
            plain.semantic("clock")
        self.assertEqual(self.encoder.calls, [])

    def test_keyword_metadata_filters_and_stable_ties(self):
        b = self.record("format.b", title="FLOW BYTES", tags=("source", "bytes"), typ="bytes")
        a = self.record("format.a", title="FLOW BYTES", tags=("source", "bytes"), typ="bytes")
        self.record("not-this-kind", kind="dictionary", domain="taxonomy", tags=("source", "bytes"))
        self.record("not-this-tag", tags=("source",), description="flow bytes")
        self.record("not-this-scope", scope=self.b, tags=("source", "bytes"))
        page = self.search.keyword("flow bytes", kind="component", domain="parser", tags=("SOURCE", "bytes"))
        self.assertEqual([h.ref for h in page.hits], [a, b])
        page = self.search.keyword("", kind="dictionary", tags=("source",))
        self.assertEqual([h.ref["id"] for h in page.hits], ["not-this-kind"])
        self.assertEqual(page.hits[0].method, "metadata")
        self.assertEqual(self.encoder.calls, [])

    def test_stable_watermark_lookahead_topk_and_empty_filtered_page(self):
        a = self.record("first", tags=("other",))
        self.record("second", tags=("other",))
        c = self.record("third", tags=("wanted",))
        d = self.record("fourth", tags=("wanted",))
        p = self.search.keyword("", tags=("wanted",), scan_limit=2)
        self.assertEqual((p.hits, p.scanned, p.next_after, p.complete), ((), 2, 2, False))
        self.record("late", tags=("wanted",))
        rest = self.search.keyword("", tags=("wanted",), through=p.through, after=p.next_after, scan_limit=2)
        self.assertEqual({h.ref["id"] for h in rest.hits}, {c["id"], d["id"]})
        self.assertTrue(rest.all_visible_matches_returned)
        top = self.search.keyword("", tags=("wanted",), through=p.through, top_k=1)
        self.assertEqual((top.matched, len(top.hits), top.complete, top.all_visible_matches_returned),
                         (2, 1, True, False))
        self.assertEqual(self.search.exact(a).ref, a)  # exact not limited by top-k or watermark

    def test_query_and_scan_limits_fail_closed_before_provider(self):
        for kwargs in (dict(top_k=0), dict(top_k=True), dict(top_k=MAX_TOP_K+1),
                       dict(scan_limit=MAX_SCAN+1), dict(after=-1), dict(through=42),
                       dict(tags=("two words",)), dict(tags="token"), dict(kind="bad"), dict(domain="all")):
            with self.subTest(kwargs=kwargs), self.assertRaises(SearchError):
                self.search.keyword("login", **kwargs)
        for invalid in ("", "   ", "###", "x"*513, "login\nRAW", "\udc00"):
            with self.subTest(invalid=repr(invalid)), self.assertRaises(SearchError):
                self.search.keyword(invalid)
        with self.assertRaises(SearchError):
            self.search.index(scan_limit=17)
        self.assertEqual(self.encoder.calls, [])

    def test_bounded_window_spans_registry_batches(self):
        ref = self.record("only")
        stub = self.registry.session(self.a, "unused")
        item = stub.get_metadata(ref)
        reads = []
        def batch(*, kind, domain, after, through, limit):
            reads.append((after, limit))
            return [dict(item, ordinal=i) for i in range(after+1, min(after+limit, through)+1)]
        with patch.object(stub, "snapshot", return_value=300), patch.object(stub, "list_published", batch):
            page = KnowledgeSearch(stub).keyword("clock", scan_limit=MAX_SCAN)
        self.assertEqual(reads, [(0, 128), (128, 128), (256, 1)])
        self.assertEqual((page.scanned, page.next_after, len(page.hits)), (256, 256, 8))

    def test_optional_vector_retrieval_bounded_and_not_proof(self):
        wrong = self.record("a.not-a-time", title="System clock", typ="string")
        right = self.record("b.time", title="System clock", typ="timestamp")
        self.record("gain", title="Signal strength", typ="bytes")
        pending = self.search.semantic("когда")
        self.assertEqual((pending.unindexed, pending.hits, self.encoder.calls), (3, (), []))
        self.assertFalse(pending.all_visible_matches_returned)
        index = self.search.index()
        self.assertEqual((index.scanned, index.written, index.reused), (3, 3, 0))
        self.assertEqual((self.search.index().reused, len(self.encoder.calls)), (3, 3))
        match = self.search.semantic("когда", top_k=2)
        self.assertEqual([(h.ref, h.score, h.method) for h in match.hits],
                         [(wrong, 1.0, "semantic"), (right, 1.0, "semantic")])
        # Equal maximum similarity for incompatible types. Independent owner read/verification
        # (NOT max score) resolves this fixture; the search returns no rule, status or proof.
        verifier = self.registry.session(self.a, "verifier", roles=("auditor",))
        valid = [h.ref for h in match.hits if verifier.read(h.ref)["content"]["type"] == "timestamp"]
        self.assertEqual(valid, [right])
        self.assertFalse(hasattr(match.hits[0], "verified"))
        indexed_text = [t for p, t in self.encoder.calls if p.purpose == "document"]
        self.assertTrue(all("PRIVATE_BODY_SENTINEL" not in t and self.a["tenant_id"] not in t for t in indexed_text))
        self.assertEqual(self.encoder.calls[-1][0].purpose, "query")

    def test_scope_and_acl_before_scoring_and_after_dispatch(self):
        a = self.record("same.id")
        self.record("second.id", title="Rate control")
        b = self.record("same.id", scope=self.b)
        self.search.index()
        other = KnowledgeSearch(self.registry.session(self.b, "client"), vectors=self.vectors, embedder=self.encoder)
        self.assertEqual((other.semantic("clock").unindexed, len(self.encoder.calls)), (1, 2))
        other.index()
        self.assertEqual([h.ref for h in other.semantic("clock").hits], [b])
        with self.assertRaises(KnowledgeError):
            other.exact(a)
        self.hidden.add("second.id")
        self.assertEqual([h.ref for h in self.search.semantic("clock").hits], [a])
        self.encoder.hook = lambda pin, _: (self.hidden.add("same.id") or [1.,0.,0.])
        with self.assertRaisesRegex(KnowledgeError, "knowledge.denied"):
            self.search.semantic("clock")
        self.encoder.calls.clear()
        self.assertEqual((self.search.semantic("clock").hits, self.encoder.calls), ((), []))

    def test_revocation_during_index_does_not_cache_vector(self):
        self.record("r")
        self.encoder.hook = lambda pin, _: (self.hidden.add("r") or [1., 0., 0.])
        with self.assertRaisesRegex(KnowledgeError, "knowledge.denied"):
            self.search.index()
        self.hidden.clear()
        self.encoder.hook = None
        self.assertEqual(self.search.semantic("clock").unindexed, 1)

    def test_restart_profile_versions_and_projection_invalidation(self):
        prev = self.record("versioned")
        self.search.index()
        with SQLiteVectors(self.path) as reopened:
            original = KnowledgeSearch(self.client, vectors=reopened, embedder=self.encoder)
            self.assertEqual(original.index().reused, 1)
            for key, value in (("provider","other"), ("model","another"), ("revision","v2"), ("dimensions",5)):
                enc = ControlledVectors(replace(self.encoder.profile, **{key:value}))
                other = KnowledgeSearch(self.client, vectors=reopened, embedder=enc)
                self.assertEqual((other.semantic("clock").unindexed, len(enc.calls)), (1, 0))
            with patch("ares_core.knowledge_search._metadata_text", return_value="updated projection"):
                self.assertEqual(original.semantic("clock").unindexed, 1)
                self.assertEqual(original.index().written, 1)
            self.assertEqual(original.semantic("clock").unindexed, 1)
            self.assertEqual(original.index().written, 1)
            # Scope+logical version are identical, projection is unchanged; restored
            # authority has different immutable content and must NOT reuse the old vector.
            restored = KnowledgeRegistry(":memory:", gate=catalog_gate)
            self.addCleanup(restored.close)
            newer = self.record("versioned", typ="bytes", registry=restored)
            self.assertNotEqual(prev["digest"], newer["digest"])
            changed = KnowledgeSearch(restored.session(self.a, "client"), vectors=reopened, embedder=self.encoder)
            self.assertEqual(changed.semantic("clock").unindexed, 1)
            self.assertEqual(changed.index().written, 1)
            self.assertEqual(original.semantic("clock").unindexed, 1)
        disk = self.path.read_bytes()
        for sensitive in [b"PRIVATE_BODY_SENTINEL", b"Clock conversion", b"versioned", self.a["tenant_id"].encode()]:
            self.assertNotIn(sensitive, disk)

    def test_bad_vectors_and_corrupt_cache_fail_closed(self):
        self.record("bad")
        for invalid in ([0,0,0], [1,2], [1,True,3], [1,float("inf"),1], [float("nan"),0,1], [10**400,0,1]):
            self.encoder.hook = lambda *_, invalid=invalid: invalid
            with self.subTest(invalid=str(invalid)[:40]), self.assertRaisesRegex(SearchError, "embedding.invalid_vector"):
                self.search.index()
            self.assertEqual(self.search.semantic("clock").unindexed, 1)
        self.encoder.hook = lambda *_: [5e-324, 5e-324, 0.]
        self.assertEqual(self.search.index().written, 1)
        self.assertAlmostEqual(self.search.semantic("clock").hits[0].score, 1)
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE k02_vectors_v1 SET vector_digest='wrong'")
        self.assertEqual(self.search.semantic("clock").unindexed, 1)
        self.assertEqual(self.search.index().written, 1)

    def test_versioned_document_and_query_pins_not_substitutable(self):
        v1 = self.record("clock")
        v2 = self.record("clock", version="1.1.0", previous=v1)
        d, other = self.search.document_pin(v1), self.search.document_pin(v2)
        q = self.search.query_pin("когда")
        self.assertNotEqual(d, other)
        self.assertEqual(d.ref_digest, content_digest(v1))
        self.assertEqual(d.text_digest, other.text_digest)
        self.assertEqual((d.purpose, q.purpose, q.ref_digest), ("document", "query", None))
        self.encoder.profile = replace(self.encoder.profile, revision="different")
        with self.assertRaisesRegex(SearchError, "embedding.profile_changed"):
            self.search.index()

    def test_precomputed_query_is_a_read_only_bound_scope_profile_and_query(self):
        ref = self.record("clock")
        self.search.index()
        offline = KnowledgeSearch(self.client, vectors=self.vectors, profile=self.encoder.profile)
        pin = offline.query_pin("когда")
        self.encoder.calls.clear()
        self.assertEqual(offline.semantic_by_vector("когда", pin, [1.,0.,0.]).hits[0].ref, ref)
        for changed in [replace(pin, scope_digest="a"*64), replace(pin, purpose="document"),
                        replace(pin, profile=replace(pin.profile, revision="other")), offline.query_pin("other")]:
            with self.assertRaisesRegex(SearchError, "embedding.egress_denied"):
                offline.semantic_by_vector("когда", changed, [1,0,0])
        with self.assertRaisesRegex(SearchError, "embedding.invalid_vector"):
            offline.semantic_by_vector("когда", pin, [1,0])
        for call in (lambda: offline.index(), lambda: offline.semantic("когда")):
            with self.assertRaisesRegex(SearchError, "embedding.disabled"):
                call()
        self.assertEqual(self.encoder.calls, [])

    def test_exact_id_and_version_can_discover_pin_but_latest_is_never_implicit(self):
        ref = self.record("named")
        self.assertEqual(self.search.exact_version(domain="parser", kind="component", id="named",
                                                  version="1.0.0").ref, ref)
        self.assertIsNone(self.search.exact_version(domain="parser", kind="component", id="named",
                                                    version="0.9.0"))
        with self.assertRaises(SearchError):
            self.search.exact_version(domain="parser", kind="component", id="named", version=None)

    @unittest.skipIf(os.name == "nt", "POSIX file permissions")
    def test_durable_vectors_require_protected_regular_file(self):
        self.assertEqual(self.path.stat().st_mode & 0o077, 0)
        unsafe = self.path.parent / "public.sqlite"
        unsafe.touch()
        unsafe.chmod(0o644)
        with self.assertRaisesRegex(SearchError, "embedding.cache_unavailable"):
            SQLiteVectors(unsafe)
        alias = self.path.parent / "link.sqlite"
        alias.symlink_to(self.path)
        with self.assertRaisesRegex(SearchError, "embedding.cache_unavailable"):
            SQLiteVectors(alias)

    def test_queued_http_index_rechecks_registry_permissions_at_dispatch(self):
        ref = self.record("queued")
        def revoke_during_admission(pin, dispatch):
            self.hidden.add("queued")
            return dispatch()
        net = ProtectedHTTPEmbeddings(self.encoder.profile, endpoint="https://example.invalid/v1/embeddings",
                                      api_key_env="MOCK_EMBED_KEY", gateway=revoke_during_admission)
        search = KnowledgeSearch(self.client, vectors=self.vectors, embedder=net)
        net.approve_synthetic(search.document_pin(ref), confirmed_synthetic=True)
        with patch("ares_core.knowledge_search.os.environ", {"MOCK_EMBED_KEY":"synthetic-placeholder"}), \
             patch("ares_core.knowledge_search.http.client.HTTPSConnection") as transport:
            with self.assertRaisesRegex(SearchError, "embedding.egress_denied"):
                search.index()
            transport.assert_not_called()
        self.hidden.clear()
        self.assertEqual(self.search.semantic("clock").unindexed, 1)
