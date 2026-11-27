"""Rspamd post-delivery HTTP /checkv2 scanner client and deterministic mock (S06)."""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx

from packages.analyzers.rdap_dns.policy import SsrfBlockedError
from packages.analyzers.scanners.models import RspamdScanResult, RspamdSymbol
from packages.privacy.redaction import redact_sensitive_text

DEFAULT_ALLOWED_RSPAMD_HOSTS: frozenset[str] = frozenset({"rspamd", "127.0.0.1", "localhost"})

_SMTP_DEPENDENT_PREFIXES = (
    "R_SPF_",
    "SPF_",
    "R_DKIM_",
    "DKIM_",
    "DMARC_",
    "RBL_",
    "DNSBL_",
    "RECEIVED_",
    "HFILTER_",
    "IP_SCORE",
    "ASN",
    "ARC_",
)


def is_smtp_dependent_symbol(symbol_name: str) -> bool:
    """Identify Rspamd symbols that depend on live SMTP peer context rather than MIME content."""
    upper = symbol_name.strip().upper()
    return upper.startswith(_SMTP_DEPENDENT_PREFIXES)


def validate_internal_scanner_url(url: str, allowed_hosts: frozenset[str]) -> None:
    """Restrict Rspamd client endpoints to explicit internal hosts (prevents SSRF)."""
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in {"http", "https"}:
        raise SsrfBlockedError("Rspamd endpoint must use http or https.")
    if parts.username or parts.password:
        raise SsrfBlockedError("Rspamd endpoint must not embed credentials.")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SsrfBlockedError("Rspamd endpoint is missing a hostname.")
    normalized_allow = {h.strip().lower().rstrip(".") for h in allowed_hosts}
    if host not in normalized_allow:
        raise SsrfBlockedError(f"Rspamd host '{host}' is not in allowed_hosts.")


class RspamdScanner(ABC):
    """Abstract post-delivery Rspamd scanner interface (never relays or modifies mail)."""

    @abstractmethod
    def scan_mime(self, raw_mime: bytes) -> RspamdScanResult:
        """Scan bounded MIME bytes via Rspamd scanner mode."""

    @abstractmethod
    def healthcheck(self) -> bool:
        """Return True if Rspamd /ping responds with pong."""


class HttpRspamdScanner(RspamdScanner):
    """Isolated HTTP client for Rspamd /checkv2 with SSRF guard and fail-closed errors."""

    def __init__(
        self,
        *,
        base_url: str = "http://rspamd:11333",
        allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_RSPAMD_HOSTS,
        max_scan_bytes: int = 25_000_000,
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.allowed_hosts = allowed_hosts
        self.max_scan_bytes = max_scan_bytes
        self.timeout_seconds = timeout_seconds
        self._transport = transport
        self._clock = clock or (lambda: datetime.now(UTC))

    def scan_mime(self, raw_mime: bytes) -> RspamdScanResult:
        now = self._clock()
        sha256_hex = hashlib.sha256(raw_mime).hexdigest()
        endpoint = f"{self.base_url}/checkv2"
        host = (urlsplit(endpoint).hostname or "").strip().lower()
        source = f"rspamd:{host or 'unknown'}"

        if len(raw_mime) > self.max_scan_bytes:
            return RspamdScanResult(
                status="limit_exceeded",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(raw_mime),
                source=source,
                scanned_at_utc=now,
                detail_redacted="payload_exceeds_max_scan_bytes",
            )

        try:
            validate_internal_scanner_url(endpoint, self.allowed_hosts)
        except SsrfBlockedError as exc:
            return RspamdScanResult(
                status="error",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(raw_mime),
                source=source,
                scanned_at_utc=now,
                detail_redacted=redact_sensitive_text(f"ssrf_blocked: {exc}")[:512],
            )

        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=self.timeout_seconds,
                transport=self._transport,
            ) as client:
                response = client.post(
                    endpoint,
                    content=raw_mime,
                    headers={"Content-Type": "message/rfc822"},
                )
        except httpx.TimeoutException:
            return RspamdScanResult(
                status="timeout",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(raw_mime),
                source=source,
                scanned_at_utc=now,
                detail_redacted="rspamd_request_timeout",
            )
        except httpx.HTTPError as exc:
            return RspamdScanResult(
                status="error",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(raw_mime),
                source=source,
                scanned_at_utc=now,
                detail_redacted=redact_sensitive_text(f"rspamd_http_error: {exc}")[:512],
            )

        if 300 <= response.status_code < 400:
            return RspamdScanResult(
                status="error",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(raw_mime),
                source=source,
                scanned_at_utc=now,
                detail_redacted="redirect_blocked",
            )
        if response.status_code != 200:
            return RspamdScanResult(
                status="error",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(raw_mime),
                source=source,
                scanned_at_utc=now,
                detail_redacted=f"rspamd_http_{response.status_code}",
            )

        try:
            payload = response.json()
        except ValueError:
            return RspamdScanResult(
                status="error",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(raw_mime),
                source=source,
                scanned_at_utc=now,
                detail_redacted="rspamd_invalid_json",
            )

        if not isinstance(payload, dict):
            return RspamdScanResult(
                status="error",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(raw_mime),
                source=source,
                scanned_at_utc=now,
                detail_redacted="rspamd_unexpected_payload_type",
            )

        raw_symbols = payload.get("symbols")
        content_syms: list[RspamdSymbol] = []
        smtp_syms: list[RspamdSymbol] = []

        if isinstance(raw_symbols, dict):
            for sym_name in sorted(raw_symbols):
                meta = raw_symbols[sym_name]
                if not isinstance(meta, dict):
                    continue
                smtp_dep = is_smtp_dependent_symbol(str(sym_name))
                sym_obj = RspamdSymbol(
                    name=str(sym_name)[:128],
                    score=float(meta.get("score", 0.0)),
                    description=str(meta.get("description", ""))[:256],
                    smtp_dependent=smtp_dep,
                )
                if smtp_dep:
                    smtp_syms.append(sym_obj)
                else:
                    content_syms.append(sym_obj)

        score_val = payload.get("score")
        req_score_val = payload.get("required_score")
        action_val = payload.get("action")

        return RspamdScanResult(
            status="ok",
            payload_sha256=sha256_hex,
            payload_size_bytes=len(raw_mime),
            score=float(score_val) if isinstance(score_val, int | float) else None,
            required_score=(
                float(req_score_val) if isinstance(req_score_val, int | float) else None
            ),
            action=str(action_val)[:64] if action_val is not None else None,
            content_symbols=tuple(content_syms),
            smtp_dependent_symbols=tuple(smtp_syms),
            source=source,
            scanned_at_utc=now,
        )

    def healthcheck(self) -> bool:
        ping_url = f"{self.base_url}/ping"
        try:
            validate_internal_scanner_url(ping_url, self.allowed_hosts)
            with httpx.Client(
                follow_redirects=False,
                timeout=self.timeout_seconds,
                transport=self._transport,
            ) as client:
                response = client.get(ping_url)
                return response.status_code == 200 and "pong" in response.text.lower()
        except (SsrfBlockedError, httpx.HTTPError):
            return False


class MockRspamdScanner(RspamdScanner):
    """Deterministic offline Rspamd mock for unit and rule-engine tests."""

    def __init__(
        self,
        *,
        results_by_sha256: dict[str, RspamdScanResult] | None = None,
        max_scan_bytes: int = 25_000_000,
        healthy: bool = True,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._results = results_by_sha256 or {}
        self.max_scan_bytes = max_scan_bytes
        self.healthy = healthy
        self._clock = clock or (lambda: datetime.now(UTC))
        self.scanned_sha256s: list[str] = []

    def scan_mime(self, raw_mime: bytes) -> RspamdScanResult:
        now = self._clock()
        sha256_hex = hashlib.sha256(raw_mime).hexdigest()
        self.scanned_sha256s.append(sha256_hex)

        if len(raw_mime) > self.max_scan_bytes:
            return RspamdScanResult(
                status="limit_exceeded",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(raw_mime),
                source="mock_rspamd",
                scanned_at_utc=now,
                detail_redacted="payload_exceeds_max_scan_bytes",
            )

        if sha256_hex in self._results:
            return self._results[sha256_hex]

        return RspamdScanResult(
            status="ok",
            payload_sha256=sha256_hex,
            payload_size_bytes=len(raw_mime),
            score=0.0,
            required_score=15.0,
            action="no action",
            source="mock_rspamd",
            scanned_at_utc=now,
        )

    def healthcheck(self) -> bool:
        return self.healthy
