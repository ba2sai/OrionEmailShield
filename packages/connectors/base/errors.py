"""Domain exceptions for read-only ProviderConnector implementations."""

from __future__ import annotations


class ConnectorError(Exception):
    """Base error for connector failures (never masks failure as safe)."""


class ConnectorAuthError(ConnectorError):
    """Raised when provider credentials or consent are invalid, expired, or revoked (401/403)."""


class ConnectorRateLimitError(ConnectorError):
    """Raised on provider throttling (HTTP 429) with optional Retry-After guidance."""

    def __init__(self, message: str, retry_after_seconds: float | None = None) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds


class ConnectorCursorExpiredError(ConnectorError):
    """Raised when a delta/history cursor is expired or invalid (404/410) and requires resync."""


class ConnectorLimitExceededError(ConnectorError):
    """Raised when fetching MIME or attachment payload exceeds configured hard byte limits."""


class ConnectorTransientError(ConnectorError):
    """Raised on transient network or upstream 5xx errors eligible for bounded retry."""
