"""Redact sensitive values before scan data is persisted, displayed, or sent to AI."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_REDACTED = "[REDACTED]"
_SENSITIVE_KEY = re.compile(
    r"(?:^|[-_])(?:access[-_]?token|refresh[-_]?token|token|api[-_]?key|"
    r"secret|password|passwd|authorization|auth|session(?:id)?|cookie|"
    r"jwt|signature|sig|credential|code)(?:$|[-_])",
    re.IGNORECASE,
)

# Explicit allowlist: never persist Set-Cookie, Authorization, or proxy auth headers.
SAFE_RESPONSE_HEADERS = {
    "cache-control",
    "content-length",
    "content-type",
    "date",
    "etag",
    "expires",
    "last-modified",
    "server",
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "x-frame-options",
}


def redact_url(url: str) -> str:
    """Return a display/storage-safe URL without credentials, fragments or secret query values."""
    try:
        parts = urlsplit(url)
        # Rebuild netloc without userinfo, even though the transport rejects it.
        hostname = parts.hostname or ""
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        port = f":{parts.port}" if parts.port is not None else ""
        netloc = hostname + port
        query = []
        for key, value in parse_qsl(parts.query, keep_blank_values=True):
            query.append((key, _REDACTED if _SENSITIVE_KEY.search(key) else value))
        return urlunsplit((parts.scheme, netloc, parts.path, urlencode(query), ""))
    except (TypeError, ValueError):
        return "[REDACTED URL]"


def safe_response_headers(headers) -> dict[str, str]:
    """Keep only low-risk response metadata; cookie and authentication headers are excluded."""
    safe = {}
    for key, value in headers.items():
        normalized = str(key).lower()
        if normalized in SAFE_RESPONSE_HEADERS:
            safe[str(key)] = str(value)[:4096]
    return safe
