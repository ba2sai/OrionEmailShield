"""Redaction helpers preventing tokens, credentials, and raw bodies from entering logs."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

REDACTED = "***REDACTED***"

_SENSITIVE_KEY_TOKENS = (
    "authorization",
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "client_secret",
    "refresh_token",
    "access_token",
    "private_key",
    "raw_mime",
    "raw_bytes",
    "body",
)

_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")
_BASIC_AUTH_RE = re.compile(r"(?i)\b(Basic\s+)[A-Za-z0-9+/=]{8,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_URL_CREDENTIALS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]*:[^/\s@]+)@")
_PEM_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?"
)
_CLOUD_TOKEN_RE = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|code|secret|key|auth|sig|password)=)[^&\s]+"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|secret|client_secret|api_key|access_token|refresh_token)\s*[:=]\s*([^\s,;]+)"
)


def redact_sensitive_text(text: str) -> str:
    """Scrub bearer/basic auth, JWTs, URL credentials, PEM keys, tokens, and KV secrets."""
    scrubbed = _PEM_KEY_BLOCK_RE.sub(REDACTED, text)
    scrubbed = _BEARER_RE.sub(rf"\1{REDACTED}", scrubbed)
    scrubbed = _BASIC_AUTH_RE.sub(rf"\1{REDACTED}", scrubbed)
    scrubbed = _JWT_RE.sub(REDACTED, scrubbed)
    scrubbed = _URL_CREDENTIALS_RE.sub(rf"\1{REDACTED}@", scrubbed)
    scrubbed = _CLOUD_TOKEN_RE.sub(REDACTED, scrubbed)
    scrubbed = _QUERY_SECRET_RE.sub(rf"\1{REDACTED}", scrubbed)
    scrubbed = _KV_SECRET_RE.sub(rf"\1={REDACTED}", scrubbed)
    return scrubbed


def redact_mapping(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive keys and string values in structured log dictionaries."""
    sanitized: dict[str, Any] = {}
    for key, value in payload.items():
        key_lower = key.lower()
        if any(token in key_lower for token in _SENSITIVE_KEY_TOKENS):
            sanitized[key] = REDACTED
        elif isinstance(value, Mapping):
            sanitized[key] = redact_mapping(value)
        elif isinstance(value, list | tuple):
            sanitized[key] = [
                redact_mapping(item)
                if isinstance(item, Mapping)
                else (redact_sensitive_text(item) if isinstance(item, str) else item)
                for item in value
            ]
        elif isinstance(value, str):
            sanitized[key] = redact_sensitive_text(value)
        else:
            sanitized[key] = value
    return sanitized
