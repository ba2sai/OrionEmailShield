"""Hybrid domain blacklist orchestrator combining local feeds and passive DNSBL."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path

from packages.analyzers.blacklists.dnsbl import (
    DnsblProvider,
    DnsblZoneQueryResult,
    DnspythonDnsblProvider,
    sanitize_dnsbl_zone_label,
)
from packages.analyzers.blacklists.feeds import LocalDomainBlocklistStore
from packages.analyzers.blacklists.models import (
    BlacklistHit,
    BlacklistPolicy,
    DomainBlacklistResult,
)
from packages.analyzers.rdap_dns.cache import DomainIntelCache, InMemoryDomainIntelCache
from packages.analyzers.rdap_dns.policy import DomainLookupPolicy, evaluate_domain_eligibility
from packages.analyzers.rdap_dns.rate_limit import SlidingWindowRateLimiter
from packages.normalization.domain import normalize_domain


def _parse_bool_env(raw: str | None, *, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def load_blacklist_policy_from_env(
    *,
    confidential_domains: frozenset[str] = frozenset(),
    protected_domains: frozenset[str] = frozenset(),
) -> BlacklistPolicy:
    """Load BlacklistPolicy cleanly from environment variables."""
    zones_raw = os.environ.get("ORION_DNSBL_ZONES", "multi.uribl.com")
    zones = tuple(z.strip().lower().rstrip(".") for z in zones_raw.split(",") if z.strip())

    raw_dqs = (os.environ.get("ORION_SPAMHAUS_DQS_KEY") or "").strip()
    dqs_key = None if not raw_dqs or raw_dqs.startswith("CHANGE_ME_") else raw_dqs

    feeds_dir_raw = os.environ.get("ORION_THREAT_FEEDS_DIR", "").strip()
    feeds_dir = Path(feeds_dir_raw) if feeds_dir_raw else None

    manual_raw = os.environ.get("ORION_LOCAL_DENYLIST_DOMAINS", "")
    manual_denylist = frozenset(
        d.strip().lower().rstrip(".") for d in manual_raw.split(",") if d.strip()
    )

    return BlacklistPolicy(
        dnsbl_enabled=_parse_bool_env(os.environ.get("ORION_DNSBL_ENABLED"), default=True),
        dnsbl_zones=zones,
        spamhaus_dqs_key=dqs_key,
        dnsbl_timeout_seconds=float(os.environ.get("ORION_DNSBL_TIMEOUT_SECONDS", "2.5")),
        positive_ttl_seconds=int(os.environ.get("ORION_DNSBL_POSITIVE_TTL_SECONDS", "3600")),
        negative_ttl_seconds=int(os.environ.get("ORION_DNSBL_NEGATIVE_TTL_SECONDS", "600")),
        max_url_domains_per_message=int(os.environ.get("ORION_DNSBL_MAX_URL_DOMAINS", "5")),
        threat_feeds_dir=feeds_dir,
        manual_denylist_domains=manual_denylist,
        confidential_domains=confidential_domains,
        protected_domains=protected_domains,
    )


class DomainBlacklistService:
    """Privacy-preserving domain reputation service (local feeds + passive DNSBL)."""

    def __init__(
        self,
        policy: BlacklistPolicy | None = None,
        *,
        dnsbl_provider: DnsblProvider | None = None,
        local_store: LocalDomainBlocklistStore | None = None,
        cache: DomainIntelCache | None = None,
        rate_limiter: SlidingWindowRateLimiter | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.policy = policy or BlacklistPolicy()
        self.dnsbl_provider = dnsbl_provider or DnspythonDnsblProvider(clock=clock)
        self.local_store = local_store or LocalDomainBlocklistStore(
            feeds_dir=self.policy.threat_feeds_dir,
            manual_denylist_domains=self.policy.manual_denylist_domains,
            protected_domains=self.policy.protected_domains,
        )
        self.cache = cache or InMemoryDomainIntelCache()
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter(
            max_requests=self.policy.rate_limit_max_requests,
            window_seconds=self.policy.rate_limit_window_seconds,
        )
        self._clock = clock or (lambda: datetime.now(UTC))
        self._dnsbl_eligibility_policy = DomainLookupPolicy(
            confidential_domains=self.policy.confidential_domains | self.policy.protected_domains,
            allow_reserved_test_domains=self.policy.allow_reserved_test_domains,
            timeout_seconds=self.policy.dnsbl_timeout_seconds,
        )

    def _effective_zones(self) -> tuple[str, ...]:
        zones = list(self.policy.dnsbl_zones)
        dqs = (self.policy.spamhaus_dqs_key or "").strip()
        if dqs and not dqs.startswith("CHANGE_ME_"):
            dqs_zone = f"{dqs}.dbl.dq.spamhaus.net"
            if dqs_zone not in zones:
                zones.append(dqs_zone)
        return tuple(zones)

    def _ttl_for_result(self, result: DnsblZoneQueryResult) -> int:
        if result.status == "listed":
            return self.policy.positive_ttl_seconds
        if result.status in {"not_listed", "timeout", "error"}:
            return self.policy.negative_ttl_seconds
        return 0

    def _query_zone_cached(
        self,
        registrable: str,
        zone: str,
    ) -> DnsblZoneQueryResult:
        zone_label = sanitize_dnsbl_zone_label(zone)
        cache_key = f"dnsbl:{zone_label}:{registrable}"
        cached = self.cache.get(cache_key)
        if cached is not None:
            parsed = DnsblZoneQueryResult.model_validate_json(cached)
            cached_hits = tuple(
                h.model_copy(update={"from_cache": True}) for h in parsed.hits
            )
            return parsed.model_copy(update={"hits": cached_hits, "from_cache": True})

        if not self.rate_limiter.allow():
            return DnsblZoneQueryResult(
                zone_label=zone_label,
                status="rate_limited",
                detail_redacted=f"local_rate_limited:{zone_label}",
            )

        try:
            res = self.dnsbl_provider.lookup(
                registrable,
                zone,
                timeout_seconds=self.policy.dnsbl_timeout_seconds,
            )
        except Exception:
            res = DnsblZoneQueryResult(
                zone_label=zone_label,
                status="error",
                detail_redacted=f"dnsbl_provider_exception:{zone_label}",
            )

        ttl = self._ttl_for_result(res)
        if ttl > 0:
            self.cache.set(cache_key, res.model_dump_json(), ttl)
        return res

    def check_domains(self, domains: Iterable[str]) -> DomainBlacklistResult:
        """Evaluate local denylist/feeds + eligible DNSBL lookups across domains."""
        now = self._clock()
        seen_inputs: list[str] = []
        seen_set: set[str] = set()
        for raw in domains:
            clean = raw.strip().lower().rstrip(".")
            if clean and clean not in seen_set:
                seen_set.add(clean)
                seen_inputs.append(raw.strip())

        checked: list[str] = []
        hits: list[BlacklistHit] = []
        degraded: set[str] = set()
        skipped: dict[str, str] = {}
        dnsbl_checked_registrables: set[str] = set()
        effective_zones = self._effective_zones() if self.policy.dnsbl_enabled else ()

        for raw_dom in seen_inputs:
            norm = normalize_domain(raw_dom)
            if not norm.normalization_error and norm.ascii_domain:
                checked.append(norm.ascii_domain)
                local_hits = self.local_store.lookup(
                    norm.ascii_domain,
                    norm.registrable_domain,
                    observed_at_utc=now,
                )
                hits.extend(local_hits)

            if not effective_zones:
                continue

            ascii_dom, registrable, skip_status, skip_reason = evaluate_domain_eligibility(
                raw_dom,
                self._dnsbl_eligibility_policy,
            )
            if skip_status is not None or registrable is None:
                skipped[ascii_dom or raw_dom] = skip_reason
                continue

            if registrable in dnsbl_checked_registrables:
                continue
            dnsbl_checked_registrables.add(registrable)

            for zone in effective_zones:
                zone_res = self._query_zone_cached(registrable, zone)
                if zone_res.status == "listed":
                    hits.extend(zone_res.hits)
                elif zone_res.status in {"timeout", "rate_limited", "error", "unknown"}:
                    degraded.add(f"{zone_res.zone_label}:{zone_res.status}")

        return DomainBlacklistResult(
            checked_domains=tuple(checked),
            hits=tuple(hits),
            degraded_sources=tuple(sorted(degraded)),
            skipped_domains=skipped,
            observed_at_utc=now,
        )
