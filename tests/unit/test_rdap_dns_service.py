"""Unit tests for DomainIntelService, TTL/negative caching, rate limits, and RDAP/DNS providers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import dns.exception
import dns.resolver
import httpx

from packages.analyzers.rdap_dns import (
    DnspythonDnsProvider,
    DnsResult,
    DomainIntelService,
    DomainLookupPolicy,
    HttpRdapProvider,
    InMemoryDomainIntelCache,
    MockDnsProvider,
    MockRdapProvider,
    RdapResult,
    RedisDomainIntelCache,
    SlidingWindowRateLimiter,
)


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class _FakeRedisCacheClient:
    def __init__(self) -> None:
        self.store: dict[str, tuple[int, str]] = {}

    def get(self, name: str) -> str | None:
        item = self.store.get(name)
        return item[1] if item is not None else None

    def setex(self, name: str, time: int, value: str | bytes) -> bool:
        val = value.decode("utf-8") if isinstance(value, bytes) else value
        self.store[name] = (time, val)
        return True


def test_subdomain_minimized_to_registrable_domain_and_cached() -> None:
    clock = _FakeClock()
    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)
    rdap_mock = MockRdapProvider(
        responses={
            "new-firm.example": RdapResult(
                registrable_domain="new-firm.example",
                status="ok",
                source="mock_rdap",
                observed_at_utc=now_dt,
                registered_at_utc=now_dt - timedelta(days=3),
                domain_age_days=3,
                registrar="Mock Registrar",
            )
        }
    )
    dns_mock = MockDnsProvider(
        responses={
            "new-firm.example": DnsResult(
                registrable_domain="new-firm.example",
                status="ok",
                source="mock_dns",
                observed_at_utc=now_dt,
                has_mx=True,
                has_spf=True,
                has_dmarc=False,
                mx_count=1,
            )
        }
    )
    policy = DomainLookupPolicy(
        allow_reserved_test_domains=True,
        positive_ttl_seconds=60,
        negative_ttl_seconds=10,
    )
    service = DomainIntelService(
        rdap_provider=rdap_mock,
        dns_provider=dns_mock,
        cache=InMemoryDomainIntelCache(clock=clock),
        rate_limiter=SlidingWindowRateLimiter(max_requests=10, window_seconds=60.0, clock=clock),
        policy=policy,
        clock=lambda: now_dt,
    )

    first = service.lookup_domain("secret-case-2026.sub.new-firm.example")
    assert first.overall_status == "ok"
    assert first.registrable_domain == "new-firm.example"
    assert first.rdap is not None and first.rdap.domain_age_days == 3
    assert first.rdap.from_cache is False
    assert rdap_mock.queries_received == ["new-firm.example"]
    assert dns_mock.queries_received == ["new-firm.example"]

    # Second lookup hits positive TTL cache without calling providers
    second = service.lookup_domain("other-sub.new-firm.example")
    assert second.rdap is not None and second.rdap.from_cache is True
    assert second.dns is not None and second.dns.from_cache is True
    assert len(rdap_mock.queries_received) == 1
    assert len(dns_mock.queries_received) == 1

    # Advance past TTL -> refreshes
    clock.now += 61.0
    third = service.lookup_domain("new-firm.example")
    assert third.rdap is not None and third.rdap.from_cache is False
    assert len(rdap_mock.queries_received) == 2


def test_negative_caching_unknown_and_fail_closed_provider_error() -> None:
    clock = _FakeClock()
    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)
    rdap_mock = MockRdapProvider(default_status="unknown")
    dns_mock = MockDnsProvider(raise_exc=RuntimeError("unexpected dns crash Bearer tok_123"))
    service = DomainIntelService(
        rdap_provider=rdap_mock,
        dns_provider=dns_mock,
        cache=InMemoryDomainIntelCache(clock=clock),
        rate_limiter=SlidingWindowRateLimiter(max_requests=10, window_seconds=60.0, clock=clock),
        policy=DomainLookupPolicy(
            allow_reserved_test_domains=True,
            positive_ttl_seconds=3600,
            negative_ttl_seconds=20,
        ),
        clock=lambda: now_dt,
    )

    res1 = service.lookup_domain("unknown-domain.example")
    assert res1.overall_status == "error"
    assert res1.rdap is not None and res1.rdap.status == "unknown"
    assert res1.rdap.domain_age_days is None
    assert res1.dns is not None and res1.dns.status == "error"
    assert "tok_123" not in res1.dns.detail_redacted

    # Negative cache hit within 20s
    clock.now += 5.0
    res2 = service.lookup_domain("unknown-domain.example")
    assert res2.rdap is not None and res2.rdap.from_cache is True
    assert res2.dns is not None and res2.dns.from_cache is True
    assert len(rdap_mock.queries_received) == 1

    # Expired negative cache after 20s
    clock.now += 20.0
    service.lookup_domain("unknown-domain.example")
    assert len(rdap_mock.queries_received) == 2


def test_rate_limiter_returns_rate_limited_without_calling_providers() -> None:
    clock = _FakeClock()
    rdap_mock = MockRdapProvider(default_status="unknown")
    dns_mock = MockDnsProvider(default_status="unknown")
    service = DomainIntelService(
        rdap_provider=rdap_mock,
        dns_provider=dns_mock,
        cache=InMemoryDomainIntelCache(clock=clock),
        rate_limiter=SlidingWindowRateLimiter(max_requests=2, window_seconds=30.0, clock=clock),
        policy=DomainLookupPolicy(allow_reserved_test_domains=True),
    )

    # First domain uses 2 slots (1 RDAP + 1 DNS)
    first = service.lookup_domain("first.example")
    assert first.overall_status == "unknown"

    # Second domain hits rate limiter immediately
    second = service.lookup_domain("second.example")
    assert second.overall_status == "rate_limited"
    assert rdap_mock.queries_received == ["first.example"]

    # After window passes, queries work again (and rate_limited was NOT cached)
    clock.now += 31.0
    third = service.lookup_domain("second.example")
    assert third.overall_status == "unknown"
    assert rdap_mock.queries_received == ["first.example", "second.example"]


def test_http_rdap_provider_handles_200_unknown_404_429_302_and_timeout() -> None:
    now_dt = datetime(2026, 11, 27, 17, 0, tzinfo=UTC)

    def _make_provider(handler: object) -> HttpRdapProvider:
        return HttpRdapProvider(
            base_url="https://rdap.org/domain",
            transport=httpx.MockTransport(handler),  # type: ignore[arg-type]
            clock=lambda: now_dt,
        )

    # 1. Valid registration date
    p_ok = _make_provider(
        lambda req: httpx.Response(
            200,
            json={
                "events": [
                    {"eventAction": "registration", "eventDate": "2026-11-22T00:00:00Z"}
                ],
                "entities": [
                    {
                        "roles": ["registrar"],
                        "vcardArray": ["vcard", [["fn", {}, "text", "Synthetic Registrar"]]],
                    }
                ],
            },
        )
    )
    res_ok = p_ok.lookup("recent.example", timeout_seconds=2.0)
    assert res_ok.status == "ok"
    assert res_ok.domain_age_days == 5
    assert res_ok.registrar == "Synthetic Registrar"

    # 2. Missing registration date -> unknown (never clean)
    p_unk = _make_provider(lambda req: httpx.Response(200, json={"events": []}))
    res_unk = p_unk.lookup("nodate.example", timeout_seconds=2.0)
    assert res_unk.status == "unknown"
    assert res_unk.domain_age_days is None

    # 3. 404 -> not_found, 429 -> rate_limited, 302 -> redirect_blocked error
    assert _make_provider(lambda req: httpx.Response(404)).lookup(
        "missing.example", timeout_seconds=2.0
    ).status == "not_found"
    assert _make_provider(lambda req: httpx.Response(429)).lookup(
        "busy.example", timeout_seconds=2.0
    ).status == "rate_limited"
    res_302 = _make_provider(
        lambda req: httpx.Response(302, headers={"Location": "http://169.254.169.254/latest"})
    ).lookup("redir.example", timeout_seconds=2.0)
    assert res_302.status == "error"
    assert res_302.detail_redacted == "redirect_blocked"

    # 4. Timeout -> timeout
    def _timeout_handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=req)

    assert _make_provider(_timeout_handler).lookup(
        "slow.example", timeout_seconds=1.0
    ).status == "timeout"


def test_dnspython_provider_with_fake_resolver_and_redis_cache() -> None:
    class _FakeRdata:
        def __init__(self, text: str) -> None:
            self._text = text

        def __str__(self) -> str:
            return self._text

    class _FakeResolver:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.timeout = 0.0
            self.lifetime = 0.0

        def resolve(self, qname: str, rdtype: str, lifetime: float = 3.0) -> list[_FakeRdata]:
            del lifetime
            if self.mode == "nxdomain":
                raise dns.resolver.NXDOMAIN()
            if self.mode == "timeout":
                raise dns.exception.Timeout()
            if rdtype == "MX":
                return [_FakeRdata("10 mail.firma.example.")]
            if qname.startswith("_dmarc."):
                return [_FakeRdata('"v=DMARC1; p=reject;"')]
            return [_FakeRdata('"v=spf1 include:mail.firma.example -all"')]

    ok_res = DnspythonDnsProvider(resolver_factory=lambda: _FakeResolver("ok")).lookup(
        "firma.example",
        timeout_seconds=2.0,
    )
    assert ok_res.status == "ok"
    assert ok_res.has_mx is True
    assert ok_res.has_spf is True
    assert ok_res.has_dmarc is True
    assert ok_res.mx_count == 1

    assert (
        DnspythonDnsProvider(resolver_factory=lambda: _FakeResolver("nxdomain"))
        .lookup("missing.example", timeout_seconds=2.0)
        .status
        == "not_found"
    )
    assert (
        DnspythonDnsProvider(resolver_factory=lambda: _FakeResolver("timeout"))
        .lookup("slow.example", timeout_seconds=2.0)
        .status
        == "timeout"
    )

    fake_redis = _FakeRedisCacheClient()
    cache = RedisDomainIntelCache(fake_redis, "tenant-a")
    cache.set("rdap:firma.example", '{"k": 1}', 120)
    assert cache.get("rdap:firma.example") == '{"k": 1}'
    assert "orion:tenant-a:intel:rdap:firma.example" in fake_redis.store
