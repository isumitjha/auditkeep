"""A small auditkeep client for Python 3.10 or newer, standard library only.

Copy this file into your app; it is not published to a registry.

    audit = AuditKeep("https://audit.example.com", key=os.environ["AUDITKEEP_KEY"])
    audit.record("acme", {"action": "user.signed_in", "actor": {"id": user.id, "name": user.name}})
    link = viewer_url("https://audit.example.com", mint_viewer_token(secret, "acme"))
    payload = verify_webhook(secret, request.headers["auditkeep-signature"], request.body)
"""

import base64
import hashlib
import hmac
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

__all__ = [
    "AuditKeep",
    "AuditKeepError",
    "mint_viewer_token",
    "safe_segment",
    "verify_webhook",
    "viewer_url",
]


class AuditKeepError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def safe_segment(value):
    """Whether a value can be one URL path segment.

    "." and ".." would be resolved away, and a slash, backslash or percent sign could split it
    or decode into another path.
    """
    return value not in ("", ".", "..") and not re.search(r"[/\\%]", value)


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    # urllib would follow a redirect and send the API key along, even to another host.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise AuditKeepError(code, f"the server answered with a redirect to {newurl}; not following it")


class AuditKeep:
    def __init__(self, url, key, timeout=10.0, opener=None):
        self.base = url.rstrip("/")
        self.key = key
        self.timeout = timeout
        self.opener = opener or urllib.request.build_opener(_NoRedirects())

    def _url(self, tenant, rest, query=None):
        if not isinstance(tenant, str) or not safe_segment(tenant):
            raise AuditKeepError(400, f"tenant {tenant!r} can't be part of a URL path")
        prefix = urllib.parse.urlsplit(self.base).path.rstrip("/")
        path = f"{prefix}/api/v1/tenants/{urllib.parse.quote(tenant, safe='')}/{rest}"
        parts = urllib.parse.urlsplit(self.base)
        url = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, path, urllib.parse.urlencode(query or {}), "")
        )
        # The URL as sent must be exactly the path built here: nothing resolved, split or decoded.
        if urllib.parse.urlsplit(url).path != path:
            raise AuditKeepError(400, "the request would not reach its own endpoint")
        return url

    def _send(self, url, method, body=None):
        request = urllib.request.Request(
            url,
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={
                "authorization": f"Bearer {self.key}",
                "content-type": "application/json",
                "accept": "application/json",
            },
        )
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode() or "null")
        except urllib.error.HTTPError as err:
            text = err.read().decode(errors="replace")
            try:
                message = json.loads(text).get("error", text)
            except (ValueError, AttributeError):
                message = text[:300]
            raise AuditKeepError(err.code, message) from None

    def record(self, tenant, events):
        """Records up to 100 events in one batch: all of them, or none."""
        batch = [events] if isinstance(events, dict) else list(events)
        batch = [
            {**e, "occurred_at": e["occurred_at"].isoformat()}
            if isinstance(e.get("occurred_at"), datetime)
            else e
            for e in batch
        ]
        return self._send(self._url(tenant, "events"), "POST", {"events": batch})["events"]

    def search(self, tenant, **filters):
        """Newest first; pass the answer's "next" as before= for the next page."""
        query = {k: v for k, v in filters.items() if v is not None}
        return self._send(self._url(tenant, "events", query), "GET")


def mint_viewer_token(secret, tenant, ttl_seconds=900, export=False, subject=None, now=None):
    """A viewer token for one tenant, signed with AUDITKEEP_VIEWER_SECRET (at most 3600 seconds)."""
    payload = {
        "tenant": tenant,
        "exp": int(now if now is not None else time.time()) + ttl_seconds,
        "scopes": ["view", "export"] if export else ["view"],
    }
    if subject is not None:
        payload["sub"] = subject

    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    signed = "akv1." + b64(json.dumps(payload, separators=(",", ":")).encode())
    mac = hmac.new(secret.encode(), signed.encode(), hashlib.sha256).digest()
    return f"{signed}.{b64(mac)}"


def viewer_url(base_url, token):
    """The address to put in an iframe's src."""
    return f"{base_url.rstrip('/')}/viewer?token={urllib.parse.quote(token, safe='')}"


def verify_webhook(secret, header, raw_body, tolerance_seconds=300, now=None):
    """Checks a webhook delivery from auditkeep and returns its payload.

    Pass the raw request body exactly as received (bytes or str, before any JSON parsing) and
    the auditkeep-signature header. Raises AuditKeepError unless the signature matches and was
    made within tolerance_seconds of now, so a recorded delivery can't be replayed later.
    """
    body = raw_body if isinstance(raw_body, bytes) else str(raw_body).encode()
    parts = {}
    for item in (header or "").split(","):
        key, _, value = item.strip().partition("=")
        parts.setdefault(key, []).append(value)
    try:
        sent_at = int(parts.get("t", [""])[0])
    except ValueError:
        raise AuditKeepError(401, "no valid auditkeep-signature header") from None
    if abs(int(now if now is not None else time.time()) - sent_at) > tolerance_seconds:
        raise AuditKeepError(401, "the webhook signature is too old")
    expected = hmac.new(secret.encode(), str(sent_at).encode() + b"." + body, hashlib.sha256).hexdigest()
    candidates = [given for given in parts.get("v1", []) if re.fullmatch(r"[0-9a-f]{64}", given)]
    if not any(hmac.compare_digest(expected, given) for given in candidates):
        raise AuditKeepError(401, "the webhook signature does not match")
    return json.loads(body)
