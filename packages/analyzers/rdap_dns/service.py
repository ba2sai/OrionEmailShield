"""Orchestrated passive RDAP/DNS intelligence service with caching, rate limit, and guards."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from packages.analyzers.rdap_dns.cache import DomainIntelCache, InMemoryDomainIntelCache
from packages.analyzers.rdap_dns.models import (
    DnsResult,
    DomainIntelligenceResult,
    LookupStatus,
    RdapResult,
)
from packages.analyzers.rdap_dns.policy import (
    DomainLookupPolicy,
    evaluate_domain_eligibility,
)
from packages.analyzers.rdap_dns.providers import DnsProvider, RdapProvider
from packages.analyzers.rdap_dns.rate_limit import SlidingWindowRateLimiter
from packages.privacy.redaction import redact_sensitive_text


def _combine_status(rdap_status: LookupStatus, dns_status: LookupStatus) -> LookupStatus:
    if rdap_status == "ok" and dns_status == "ok":
        return "ok"
    for priority in ("rate_limited", "timeout", "error", "not_found", "unknown"):
        if rdap_status == priority or dns_status == priority:
            return priority
    return "unknown"


class DomainIntelService:
    """Passive domain intelligence orchestrator (registrable domain only, fail-closed)."""

    def __init__(
        self,
        *,
        rdap_provider: RdapProvider,
        dns_provider: DnsProvider,
        cache: DomainIntelCache | None = None,
        rate_limiter: SlidingWindowRateLimiter | None = None,
        policy: DomainLookupPolicy | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.policy = policy or DomainLookupPolicy()
        self.rdap_provider = rdap_provider
        self.dns_provider = dns_provider
        self.cache = cache or InMemoryDomainIntelCache()
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter(
            max_requests=self.policy.rate_limit_max_requests,
            window_seconds=self.policy.rate_limit_window_seconds,
        )
        self._clock = clock or (lambda: datetime.now(UTC))

    def _ttl_for_status(self, status: LookupStatus) -> int:
        if status == "ok":
            return self.policy.positive_ttl_seconds
        if status in {"unknown", "not_found", "timeout", "error"}:
            return self.policy.negative_ttl_seconds
        return 0

    def lookup_domain(self, raw_domain: str) -> DomainIntelligenceResult:
        """Look up RDAP + DNS metadata for the registrable domain, enforcing privacy & SSRF."""
        now = self._clock()
        ascii_domain, registrable, skip_status, reason = evaluate_domain_eligibility(
            raw_domain,
            self.policy,
        )
        if skip_status is not None or registrable is None:
            return DomainIntelligenceResult(
                queried_input_ascii=ascii_domain,
                registrable_domain=registrable,
                overall_status=skip_status or "skipped_non_public",
                observed_at_utc=now,
                skip_reason=reason,
            )

        rdap_result = self._lookup_rdap_cached(registrable, now)
        dns_result = self._lookup_dns_cached(registrable, now)
        overall = _combine_status(rdap_result.status, dns_result.status)

        return DomainIntelligenceResult(
            queried_input_ascii=ascii_domain,
            registrable_domain=registrable,
            overall_status=overall,
            observed_at_utc=now,
            rdap=rdap_result,
            dns=dns_result,
        )

    def _lookup_rdap_cached(self, registrable: str, now: datetime) -> RdapResult:
        cache_key = f"rdap:{registrable}"
        cached_json = self.cache.get(cache_key)
        if cached_json is not None:
            return RdapResult.model_validate_json(cached_json).model_copy(
                update={"from_cache": True}
            )

        if not self.rate_limiter.allow():
            return RdapResult(
                registrable_domain=registrable,
                status="rate_limited",
                source="local_rate_limiter",
                observed_at_utc=now,
                detail_redacted="rate_limit_exceeded",
            )

        try:
            result = self.rdap_provider.lookup(
                registrable,
                timeout_seconds=self.policy.timeout_seconds,
            )
        except Exception as exc:
            result = RdapResult(
                registrable_domain=registrable,
                status="error",
                source="rdap_provider_exception",
                observed_at_utc=now,
                detail_redacted=redact_sensitive_text(str(exc))[:512],
            )

        ttl = self._ttl_for_status(result.status)
        if ttl > 0:
            self.cache.set(cache_key, result.model_dump_json(), ttl)
        return result

    def _lookup_dns_cached(self, registrable: str, now: datetime) -> DnsResult:
        cache_key = f"dns:{registrable}"
        cached_json = self.cache.get(cache_key)
        if cached_json is not None:
            return DnsResult.model_validate_json(cached_json).model_copy(
                update={"from_cache": True}
            )

        if not self.rate_limiter.allow():
            return DnsResult(
                registrable_domain=registrable,
                status="rate_limited",
                source="local_rate_limiter",
                observed_at_utc=now,
                detail_redacted="rate_limit_exceeded",
            )

        try:
            result = self.dns_provider.lookup(
                registrable,
                timeout_seconds=self.policy.timeout_seconds,
            )
        except Exception as exc:
            result = DnsResult(
                registrable_domain=registrable,
                status="error",
                source="dns_provider_exception",
                observed_at_utc=now,
                detail_redacted=redact_sensitive_text(str(exc))[:512],
            )

        ttl = self._ttl_for_status(result.status)
        if ttl > 0:
            self.cache.set(cache_key, result.model_dump_json(), ttl)
        return result
