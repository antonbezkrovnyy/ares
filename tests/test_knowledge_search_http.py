"""Fake HTTPS transport only: no sockets, installed credentials, paid calls or external dependencies."""
from dataclasses import replace
import json
import io
import unittest
from unittest.mock import patch

from ares_core.contracts import content_digest, digest_bytes
from ares_core.domains import demo_scope
from ares_core.knowledge_search import (
    EmbeddingPin, EmbeddingProfile, MAX_RESPONSE, ProtectedHTTPEmbeddings, SearchError,
)


class MockTransportTests(unittest.TestCase):
    def setUp(self):
        self.profile = EmbeddingProfile("fixture-route", "fixture-vector", "v1", 2)
        self.query = "Synthetic clock lookup"
        self.pin = EmbeddingPin(content_digest(demo_scope()), "query", None,
                                digest_bytes(self.query.encode()), self.profile)
        self.endpoint = "https://example.invalid/v1/embeddings"
        self.env_name = "ARES_TEST_ONLY_EMBED_KEY"
        self.env = {"ARES_TEST_ONLY_EMBED_KEY": "synthetic-placeholder"}
        # Replace the environment mapping and the constructor itself; no credential
        # store or machine env key read and no connection occurs in any test.
        self.envpatch = patch("ares_core.knowledge_search.os.environ", self.env)
        self.envpatch.start()
        self.addCleanup(self.envpatch.stop)
        self.http = self.enterContext(patch("ares_core.knowledge_search.http.client.HTTPSConnection"))
        self.reply = self.http.return_value.getresponse.return_value
        self.reply.status = 200
        self.good = {"model": self.profile.model, "usage":{"prompt_tokens":5, "total_tokens":5},
                     "data":[{"index":0, "embedding":[3., 4.]}]}
        self.reply.read.return_value = json.dumps(self.good).encode()
        self.http.return_value.sock.fileno.return_value = 7
        self.reply.length = None
        def response():
            self.reply.read1.side_effect = io.BytesIO(self.reply.read.return_value).read
            return self.reply
        self.http.return_value.getresponse.side_effect = response
        self.receipts = []

    def gate(self, pin, dispatch):
        r = dispatch()
        self.receipts.append((pin, r))
        return r

    def port(self, gateway=None, *, approve=False):
        h = ProtectedHTTPEmbeddings(self.profile, endpoint=self.endpoint, api_key_env=self.env_name,
                                    gateway=gateway)
        if approve:
            h.approve_synthetic(self.pin, confirmed_synthetic=True)
        return h

    def test_requires_literal_https_endpoint_no_dynamic_credentials_or_redirects(self):
        for endpoint in ("http://127.0.0.1/embeddings", "https://user:password@example.invalid/embeddings",
                         "https://example.invalid/embeddings?token=test", "https://example.invalid/v1/../embeddings",
                         self.endpoint+"#", "https://example.invalid/generate", "https://example.invalid:99000/embeddings"):
            with self.subTest(endpoint=endpoint), self.assertRaisesRegex(SearchError, "embedding.endpoint_invalid"):
                ProtectedHTTPEmbeddings(self.profile, endpoint=endpoint, api_key_env=self.env_name)
        with self.assertRaisesRegex(SearchError, "embedding.config_invalid"):
            ProtectedHTTPEmbeddings(self.profile, endpoint=self.endpoint, api_key_env="direct key value")
        self.http.assert_not_called()

    def test_default_no_egress_query_and_document_exact_allowlist(self):
        for h in (self.port(approve=True), self.port(self.gate), self.port()):
            with self.assertRaisesRegex(SearchError, "embedding.egress_denied"):
                h.encode(self.pin, self.query)
        h = self.port(self.gate, approve=True)
        with self.assertRaisesRegex(SearchError, "embedding.egress_denied"):
            h.approve_synthetic(self.pin)  # cannot infer synthetic from metadata
        wrong_profile = replace(self.profile, provider="other-route")
        for p, text in [(self.pin, "PRIVATE changed input"),
                        (replace(self.pin, scope_digest="0"*64), self.query),
                        (replace(self.pin, purpose="document", ref_digest="b"*64), self.query),
                        (replace(self.pin, profile=wrong_profile), self.query)]:
            with self.assertRaisesRegex(SearchError, "embedding.egress_denied"):
                h.encode(p, text)
        h.revoke(self.pin)
        with self.assertRaisesRegex(SearchError, "embedding.egress_denied"):
            h.encode(self.pin, self.query)
        self.http.assert_not_called()

    def test_approved_wire_contains_only_text_and_profile_and_redacted_usage(self):
        h = self.port(self.gate, approve=True)
        v = h.encode(self.pin, self.query)
        self.assertAlmostEqual(v[0], .6)
        self.assertAlmostEqual(v[1], .8)
        self.http.assert_called_once_with("example.invalid", port=None, timeout=10)
        method, path, body, headers = self.http.return_value.request.call_args.args
        self.assertEqual((method, path), ("POST", "/v1/embeddings"))
        self.assertEqual(headers["Authorization"], "Bearer synthetic-placeholder")
        self.assertEqual(json.loads(body), {"model":"fixture-vector", "input":[self.query],
                                           "dimensions":2, "encoding_format":"float"})
        self.assertEqual(self.receipts[0][1].input_tokens, 5)
        self.assertTrue(all(0 < args[0] <= 16384 for args, _ in self.reply.read1.call_args_list))

    def test_drip_fed_reply_cannot_extend_absolute_read_deadline(self):
        clock = [0.]
        def open_stream():
            def drip(_limit):
                clock[0] += 0.6
                return b"x"  # never signals EOF or idles
            self.reply.read1.side_effect = drip
            return self.reply
        self.http.return_value.getresponse.side_effect = open_stream
        with patch("ares_core.knowledge_search.time.monotonic", side_effect=lambda: clock[0]):
            with self.assertRaisesRegex(SearchError, "embedding.outcome_unknown"):
                self.port(self.gate, approve=True).encode(self.pin, self.query)
        self.assertLess(self.reply.read1.call_count, 20)
        self.http.return_value.request.assert_called_once()
        self.assertFalse(self.receipts)

    def test_key_is_not_discovered_from_other_providers_or_logged(self):
        h = self.port(self.gate, approve=True)
        self.env.clear()
        self.env["UNRELATED_AI_KEY"] = "not-the-key"
        with self.assertRaisesRegex(SearchError, "embedding.credential_unavailable"):
            h.encode(self.pin, self.query)
        self.env[self.env_name] = "mocked\nheader"
        with self.assertRaisesRegex(SearchError, "embedding.credential_unavailable"):
            h.encode(self.pin, self.query)
        self.http.assert_not_called()

    def test_gateway_has_one_synchronous_dispatch_and_rechecks_revocation(self):
        saved = []
        def reject(pin, dispatch):
            saved.append(dispatch)
            raise RuntimeError("private provider material")
        h = self.port(reject, approve=True)
        with self.assertRaisesRegex(SearchError, "embedding.gateway_denied"):
            h.encode(self.pin, self.query)
        with self.assertRaisesRegex(SearchError, "embedding.egress_denied"):
            saved[0]()
        def revoked(pin, dispatch):
            h.revoke(pin)
            return dispatch()
        h = self.port(revoked, approve=True)
        with self.assertRaisesRegex(SearchError, "embedding.egress_denied"):
            h.encode(self.pin, self.query)
        self.http.assert_not_called()

        def twice(pin, dispatch):
            receipt = dispatch()
            with self.assertRaisesRegex(SearchError, "embedding.egress_denied"):
                dispatch()
            return receipt
        self.port(twice, approve=True).encode(self.pin, self.query)
        self.http.assert_called_once()

    def test_http_failure_unknown_never_retries_or_leaks_response(self):
        h = self.port(self.gate, approve=True)
        for status in [302, 403, 429, 500]:
            self.reply.status = status
            self.reply.read.return_value = b"private-server-message"
            with self.subTest(status=status), self.assertRaisesRegex(SearchError, "^embedding.outcome_unknown$"):
                h.encode(self.pin, self.query)
        self.assertEqual(self.http.call_count, 4)
        self.reply.read1.assert_not_called()
        self.reply.status = 200
        for wire in [b"private not-json", b" "*(MAX_RESPONSE+1), b'{"model":"x","model":"y"}',
                     json.dumps(dict(self.good, model="wrong")).encode(),
                     json.dumps(dict(self.good, usage={"prompt_tokens":-1,"total_tokens":5})).encode()]:
            self.reply.read.return_value = wire
            with self.assertRaisesRegex(SearchError, "^embedding.outcome_unknown$"):
                h.encode(self.pin, self.query)
        self.assertEqual(self.http.call_count, 9)
        self.assertEqual(self.receipts, [])
        self.assertEqual(self.http.return_value.close.call_count, 9)

    def test_invalid_vectors_are_not_indexed_but_known_usage_is_reported(self):
        for row in [[], [{"index":True,"embedding":[1,0]}], [{"index":0,"embedding":[float("nan"),0]}],
                    [{"index":0,"embedding":[1]}], [{"index":0,"embedding":[0,0]}]]:
            self.reply.read.return_value = json.dumps(dict(self.good, data=row)).encode()
            with self.assertRaisesRegex(SearchError, "^embedding.invalid_vector$"):
                self.port(self.gate, approve=True).encode(self.pin, self.query)
            self.assertEqual((self.receipts[-1][1].vector,self.receipts[-1][1].total_tokens), (None,5))
