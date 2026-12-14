"""SEC-005: shared atomic quota enforcement, backed by a trusted Redis service."""
from __future__ import annotations

import hashlib
from urllib.parse import urlsplit

from fastapi import HTTPException

# A fixed-window counter whose increment and expiry are one Redis operation.
# Keys contain only a digest of the caller identity; no raw user identifiers.
COUNTER_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then
    redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return count
"""


class RedisQuotaLimiter:
    def __init__(self, client, max_requests: int = 40, window: int = 60):
        if max_requests < 1 or window < 1:
            raise ValueError("Invalid quota policy")
        self.client = client
        self.max_requests = max_requests
        self.window = window

    @classmethod
    def from_url(cls, url: str):
        # Staging and production require an operator-provisioned TLS endpoint.
        parts = urlsplit(url)
        if (parts.scheme != "rediss" or not parts.hostname or parts.fragment
                or parts.query or parts.path not in ("", "/", "/0")
                or parts.port is None):
            raise ValueError("Trusted TLS Redis URL with explicit port required")
        try:
            import redis
        except ImportError as exc:
            raise ValueError("Install the approved distributed-quota dependency") from exc
        client = redis.Redis.from_url(
            url, socket_timeout=2, socket_connect_timeout=2,
            ssl_cert_reqs="required", retry_on_timeout=False,
            decode_responses=True,
        )
        return cls(client)

    def check(self, key: tuple) -> None:
        if len(key) != 2:
            raise ValueError("Quota identity must have exactly two components")
        raw = "\0".join(str(x) for x in key).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        redis_key = "secureops:quota:" + digest
        try:
            count = int(self.client.eval(
                COUNTER_SCRIPT, 1, redis_key, self.window * 1000
            ))
        except Exception:
            # Never fall back to process-local quotas if distributed state fails.
            raise HTTPException(503, "Security quota service unavailable") from None
        if count > self.max_requests:
            raise HTTPException(429, "Rate limit reached; try again soon")
