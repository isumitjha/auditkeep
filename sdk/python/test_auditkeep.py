import base64
import hashlib
import hmac
import io
import json
import unittest
import urllib.error
from datetime import datetime, timezone

from auditkeep import (
    AuditKeep,
    AuditKeepError,
    mint_viewer_token,
    safe_segment,
    verify_webhook,
    viewer_url,
)


class FakeOpener:
    """Answers every request with `answer` and keeps what was sent."""

    def __init__(self, answer=None, status=200):
        self.answer = answer if answer is not None else {"events": []}
        self.status = status
        self.sent = []

    def open(self, request, timeout):
        self.sent.append(request)
        body = io.BytesIO(json.dumps(self.answer).encode())
        if self.status >= 400:
            raise urllib.error.HTTPError(request.full_url, self.status, "error", {}, body)
        return body


class ClientTest(unittest.TestCase):
    def test_records_a_batch_with_the_key(self):
        opener = FakeOpener({"events": [{"id": "evt_1", "seq": 1, "hash": "h", "duplicate": False}]})
        audit = AuditKeep("https://audit.example.com/", key="ak_test", opener=opener)
        when = datetime(2026, 6, 1, 12, tzinfo=timezone.utc)
        recorded = audit.record("acme", {"action": "user.signed_in", "actor": {"id": "u1"}, "occurred_at": when})
        self.assertEqual(recorded[0]["seq"], 1)
        request = opener.sent[0]
        self.assertEqual(request.full_url, "https://audit.example.com/api/v1/tenants/acme/events")
        self.assertEqual(request.get_header("Authorization"), "Bearer ak_test")
        sent = json.loads(request.data)
        self.assertEqual(sent["events"][0]["occurred_at"], "2026-06-01T12:00:00+00:00")

    def test_searches_with_filters(self):
        opener = FakeOpener({"events": [], "next": None})
        AuditKeep("https://audit.example.com/base", key="k", opener=opener).search("acme", action="user.*", limit=5)
        self.assertEqual(
            opener.sent[0].full_url,
            "https://audit.example.com/base/api/v1/tenants/acme/events?action=user.%2A&limit=5",
        )

    def test_refuses_tenant_values_that_are_not_one_path_segment(self):
        audit = AuditKeep("https://audit.example.com", key="k", opener=FakeOpener())
        for bad in ["", ".", "..", "a/b", "a\\b", "%2e%2e", "../keys", 7]:
            with self.subTest(bad=bad), self.assertRaises(AuditKeepError):
                audit.record(bad, {"action": "a", "actor": {"id": "u"}})
        self.assertTrue(safe_segment("org_01H.x-y"))

    def test_turns_error_answers_into_exceptions(self):
        audit = AuditKeep("https://audit.example.com", key="k", opener=FakeOpener({"error": "no such tenant"}, 404))
        with self.assertRaises(AuditKeepError) as caught:
            audit.search("acme")
        self.assertEqual(caught.exception.status, 404)
        self.assertEqual(str(caught.exception), "no such tenant")


class WebhookTest(unittest.TestCase):
    SECRET = "whsec_test_0123456789abcdefghijklmnopqrstuvwxyz"
    BODY = b'{"tenant":"acme","events":[{"seq":1}]}'

    def header(self, body=BODY, t=1_000, secret=SECRET):
        mac = hmac.new(secret.encode(), str(t).encode() + b"." + body, hashlib.sha256).hexdigest()
        return f"t={t},v1={mac}"

    def test_accepts_a_signed_recent_delivery(self):
        self.assertEqual(verify_webhook(self.SECRET, self.header(), self.BODY, now=1_100)["tenant"], "acme")
        self.assertEqual(verify_webhook(self.SECRET, self.header(), self.BODY.decode(), now=1_100)["tenant"], "acme")

    def test_refuses_tampered_stale_foreign_and_malformed_deliveries(self):
        cases = [
            (self.header(), self.BODY.replace(b"acme", b"evil"), 1_000),
            (self.header(), self.BODY, 1_301),
            (self.header(secret="another-secret-that-is-long-enough-000"), self.BODY, 1_000),
            ("", self.BODY, 1_000),
            ("t=abc,v1=00", self.BODY, 1_000),
            ("t=1000,v1=\u00e9" * 2, self.BODY, 1_000),
        ]
        for header, body, now in cases:
            with self.subTest(header=header[:20], now=now), self.assertRaises(AuditKeepError):
                verify_webhook(self.SECRET, header, body, now=now)


class ViewerTokenTest(unittest.TestCase):
    def test_mints_the_documented_format(self):
        token = mint_viewer_token("s" * 40, "acme", ttl_seconds=600, export=True, subject="admin@acme", now=1_000)
        prefix, payload, _mac = token.split(".")
        self.assertEqual(prefix, "akv1")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        self.assertEqual(claims, {"tenant": "acme", "exp": 1_600, "scopes": ["view", "export"], "sub": "admin@acme"})
        self.assertEqual(viewer_url("https://a.example/", "x.y"), "https://a.example/viewer?token=x.y")


if __name__ == "__main__":
    unittest.main()
