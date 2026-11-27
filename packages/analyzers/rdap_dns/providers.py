"""RDAP and DNS provider contracts, HTTP/dnspython adapters, and offline mocks."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
import httpx

from packages.analyzers.rdap_dns.models import DnsResult, LookupStatus, RdapResult
from packages.analyzers.rdap_dns.policy import (
    DEFAULT_ALLOWED_RDAP_HOSTS,
    SsrfBlockedError,
    validate_rdap_endpoint_url,
)
from packages.privacy.redaction import redact_sensitive_text


class RdapProvider(ABC):
    """Abstract passive RDAP lookup provider (receives only registrable domain)."""

    @abstractmethod
    def lookup(self, registrable_domain: str, *, timeout_seconds: float) -> RdapResult:
        """Query RDAP registration metadata for ``registrable_domain``."""


class DnsProvider(ABC):
    """Abstract passive DNS posture provider (receives only registrable domain)."""

    @abstractmethod
    def lookup(self, registrable_domain: str, *, timeout_seconds: float) -> DnsResult:
        """Query MX/SPF/DMARC records for ``registrable_domain``."""


def _parse_iso_utc(raw_date: str) -> datetime | None:
    cleaned = raw_date.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _extract_registrar_name(payload: dict[str, Any]) -> str | None:
    entities = payload.get("entities")
    if not isinstance(entities, list):
        return None
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles")
        if not isinstance(roles, list) or "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    return str(prop[3])[:256]
        handle = entity.get("handle")
        if isinstance(handle, str) and handle.strip():
            return handle.strip()[:256]
    return None


class HttpRdapProvider(RdapProvider):
    """SSRF-guarded HTTP RDAP client (HTTPS allowlist, no redirects, fail-closed)."""

    def __init__(
        self,
        *,
        base_url: str = "https://rdap.org/domain",
        allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_RDAP_HOSTS,
        transport: httpx.BaseTransport | None = None,
        ip_resolver: Callable[[str], list[str]] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.allowed_hosts = allowed_hosts
        self._transport = transport
        self._ip_resolver = ip_resolver
        self._clock = clock or (lambda: datetime.now(UTC))

    def lookup(self, registrable_domain: str, *, timeout_seconds: float) -> RdapResult:
        now = self._clock()
        endpoint = f"{self.base_url}/{registrable_domain}"
        host = (urlsplit(endpoint).hostname or "").strip().lower()
        source = f"rdap:{host or 'unknown'}"

        try:
            resolved_ips = self._ip_resolver(host) if (self._ip_resolver and host) else None
            validate_rdap_endpoint_url(
                endpoint,
                self.allowed_hosts,
                resolved_ips=resolved_ips,
            )
        except SsrfBlockedError as exc:
            return RdapResult(
                registrable_domain=registrable_domain,
                status="error",
                source=source,
                observed_at_utc=now,
                detail_redacted=redact_sensitive_text(f"ssrf_blocked: {exc}")[:512],
            )

        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=timeout_seconds,
                transport=self._transport,
            ) as client:
                response = client.get(endpoint, headers={"Accept": "application/rdap+json"})
        except httpx.TimeoutException:
            return RdapResult(
                registrable_domain=registrable_domain,
                status="timeout",
                source=source,
                observed_at_utc=now,
                detail_redacted="rdap_request_timeout",
            )
        except httpx.HTTPError as exc:
            return RdapResult(
                registrable_domain=registrable_domain,
                status="error",
                source=source,
                observed_at_utc=now,
                detail_redacted=redact_sensitive_text(f"rdap_http_error: {exc}")[:512],
            )

        if 300 <= response.status_code < 400:
            return RdapResult(
                registrable_domain=registrable_domain,
                status="error",
                source=source,
                observed_at_utc=now,
                detail_redacted="redirect_blocked",
            )
        if response.status_code == 404:
            return RdapResult(
                registrable_domain=registrable_domain,
                status="not_found",
                source=source,
                observed_at_utc=now,
                detail_redacted="rdap_not_found",
            )
        if response.status_code == 429:
            return RdapResult(
                registrable_domain=registrable_domain,
                status="rate_limited",
                source=source,
                observed_at_utc=now,
                detail_redacted="rdap_upstream_429",
            )
        if response.status_code != 200:
            return RdapResult(
                registrable_domain=registrable_domain,
                status="error",
                source=source,
                observed_at_utc=now,
                detail_redacted=f"rdap_http_{response.status_code}",
            )

        try:
            payload = response.json()
        except ValueError:
            return RdapResult(
                registrable_domain=registrable_domain,
                status="error",
                source=source,
                observed_at_utc=now,
                detail_redacted="rdap_invalid_json",
            )

        if not isinstance(payload, dict):
            return RdapResult(
                registrable_domain=registrable_domain,
                status="error",
                source=source,
                observed_at_utc=now,
                detail_redacted="rdap_unexpected_payload_type",
            )

        registered_at: datetime | None = None
        events = payload.get("events")
        if isinstance(events, list):
            for event in events:
                if isinstance(event, dict) and event.get("eventAction") == "registration":
                    raw_date = event.get("eventDate")
                    if isinstance(raw_date, str):
                        registered_at = _parse_iso_utc(raw_date)
                        if registered_at is not None:
                            break

        registrar = _extract_registrar_name(payload)
        if registered_at is None:
            return RdapResult(
                registrable_domain=registrable_domain,
                status="unknown",
                source=source,
                observed_at_utc=now,
                registrar=registrar,
                detail_redacted="registration_date_missing",
            )

        age_days = max(0, int((now - registered_at).total_seconds() // 86_400))
        return RdapResult(
            registrable_domain=registrable_domain,
            status="ok",
            source=source,
            observed_at_utc=now,
            registered_at_utc=registered_at,
            domain_age_days=age_days,
            registrar=registrar,
        )


class DnspythonDnsProvider(DnsProvider):
    """Passive DNS MX/SPF/DMARC lookup using dnspython with strict timeout."""

    def __init__(
        self,
        *,
        resolver_factory: Callable[[], Any] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._resolver_factory = resolver_factory or dns.resolver.Resolver
        self._clock = clock or (lambda: datetime.now(UTC))

    def lookup(self, registrable_domain: str, *, timeout_seconds: float) -> DnsResult:
        now = self._clock()
        source = "dns:dnspython"
        resolver = self._resolver_factory()
        resolver.timeout = timeout_seconds
        resolver.lifetime = timeout_seconds

        mx_count: int | None = None
        has_mx: bool | None = None
        has_spf: bool | None = None
        has_dmarc: bool | None = None

        try:
            try:
                mx_answers = resolver.resolve(registrable_domain, "MX", lifetime=timeout_seconds)
                mx_count = len(list(mx_answers))
                has_mx = mx_count > 0
            except dns.resolver.NoAnswer:
                mx_count = 0
                has_mx = False

            try:
                txt_answers = resolver.resolve(registrable_domain, "TXT", lifetime=timeout_seconds)
                txt_strings = [str(rdata).strip('"').lower() for rdata in txt_answers]
                has_spf = any("v=spf1" in txt for txt in txt_strings)
            except dns.resolver.NoAnswer:
                has_spf = False

            try:
                dmarc_answers = resolver.resolve(
                    f"_dmarc.{registrable_domain}",
                    "TXT",
                    lifetime=timeout_seconds,
                )
                dmarc_strings = [str(rdata).strip('"').lower() for rdata in dmarc_answers]
                has_dmarc = any("v=dmarc1" in txt for txt in dmarc_strings)
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                has_dmarc = False

        except dns.resolver.NXDOMAIN:
            return DnsResult(
                registrable_domain=registrable_domain,
                status="not_found",
                source=source,
                observed_at_utc=now,
                detail_redacted="dns_nxdomain",
            )
        except dns.exception.Timeout:
            return DnsResult(
                registrable_domain=registrable_domain,
                status="timeout",
                source=source,
                observed_at_utc=now,
                detail_redacted="dns_timeout",
            )
        except dns.resolver.NoNameservers as exc:
            return DnsResult(
                registrable_domain=registrable_domain,
                status="error",
                source=source,
                observed_at_utc=now,
                detail_redacted=redact_sensitive_text(f"dns_no_nameservers: {exc}")[:512],
            )
        except Exception as exc:
            return DnsResult(
                registrable_domain=registrable_domain,
                status="error",
                source=source,
                observed_at_utc=now,
                detail_redacted=redact_sensitive_text(f"dns_error: {exc}")[:512],
            )

        return DnsResult(
            registrable_domain=registrable_domain,
            status="ok",
            source=source,
            observed_at_utc=now,
            has_mx=has_mx,
            has_spf=has_spf,
            has_dmarc=has_dmarc,
            mx_count=mx_count,
        )


class MockRdapProvider(RdapProvider):
    """Offline mock RDAP provider recording exact domains queried."""

    def __init__(
        self,
        responses: dict[str, RdapResult] | None = None,
        *,
        default_status: LookupStatus = "unknown",
        raise_exc: Exception | None = None,
    ) -> None:
        self._responses = responses or {}
        self._default_status = default_status
        self._raise_exc = raise_exc
        self.queries_received: list[str] = []

    def lookup(self, registrable_domain: str, *, timeout_seconds: float) -> RdapResult:
        del timeout_seconds
        self.queries_received.append(registrable_domain)
        if self._raise_exc is not None:
            raise self._raise_exc
        if registrable_domain in self._responses:
            return self._responses[registrable_domain]
        return RdapResult(
            registrable_domain=registrable_domain,
            status=self._default_status,
            source="mock_rdap",
            observed_at_utc=datetime.now(UTC),
            detail_redacted="mock_default_response",
        )


class MockDnsProvider(DnsProvider):
    """Offline mock DNS provider recording exact domains queried."""

    def __init__(
        self,
        responses: dict[str, DnsResult] | None = None,
        *,
        default_status: LookupStatus = "unknown",
        raise_exc: Exception | None = None,
    ) -> None:
        self._responses = responses or {}
        self._default_status = default_status
        self._raise_exc = raise_exc
        self.queries_received: list[str] = []

    def lookup(self, registrable_domain: str, *, timeout_seconds: float) -> DnsResult:
        del timeout_seconds
        self.queries_received.append(registrable_domain)
        if self._raise_exc is not None:
            raise self._raise_exc
        if registrable_domain in self._responses:
            return self._responses[registrable_domain]
        return DnsResult(
            registrable_domain=registrable_domain,
            status=self._default_status,
            source="mock_dns",
            observed_at_utc=datetime.now(UTC),
            detail_redacted="mock_default_response",
        )
