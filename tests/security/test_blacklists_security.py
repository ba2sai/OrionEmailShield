"""Negative & privacy security tests for hybrid domain blacklists (S03/S05/S10)."""

from __future__ import annotations

import socket
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from packages.analyzers.blacklists import (
    BlacklistHit,
    BlacklistPolicy,
    DnsblZoneQueryResult,
    DomainBlacklistService,
    MockDnsblProvider,
    classify_dnsbl_reply,
    sanitize_dnsbl_zone_label,
    sync_threat_feeds,
)
from packages.analyzers.rdap_dns import SsrfBlockedError


def _forbid_socket(*args: object, **kwargs: object) -> None:
    del args, kwargs
    raise AssertionError("Offline blacklist test attempted live network I/O!")


def test_confidential_protected_and_reserved_domains_never_hit_dnsbl(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(socket, "socket", _forbid_socket)
    monkeypatch.setattr(socket, "create_connection", _forbid_socket)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_socket)

    feeds_dir = tmp_path / "feeds"
    feeds_dir.mkdir()
    # Even if a poisoned public feed contains the firm's own protected domain,
    # public feed matches must NOT self-block the protected domain.
    (feeds_dir / "urlhaus.domains.txt").write_text(
        "firma-protegida.example\nattacker-poison.example\n",
        encoding="utf-8",
    )

    dnsbl_mock = MockDnsblProvider()
    policy = BlacklistPolicy(
        dnsbl_enabled=True,
        dnsbl_zones=("multi.uribl.com",),
        threat_feeds_dir=feeds_dir,
        confidential_domains=frozenset({"cliente-vip.example"}),
        protected_domains=frozenset({"firma-protegida.example"}),
        allow_reserved_test_domains=False,
    )
    svc = DomainBlacklistService(policy, dnsbl_provider=dnsbl_mock)

    res = svc.check_domains(
        [
            "sub.cliente-vip.example",
            "mail.firma-protegida.example",
            "intranet.local",
            "169.254.169.254",
            "https://portal.example/doc?token=SECRET_TOKEN",
            "socio@firma-protegida.example",
            "normal.example",
        ]
    )
    assert dnsbl_mock.queries_received == []
    assert res.hits == ()


def test_sync_threat_feeds_blocks_ssrf_redirects_and_oversized_payloads(tmp_path: Path) -> None:
    with pytest.raises(SsrfBlockedError):
        sync_threat_feeds(tmp_path, feeds=(("bad", "http://malware-filter.gitlab.io/list"),))

    with pytest.raises(SsrfBlockedError):
        sync_threat_feeds(tmp_path, feeds=(("bad", "https://evil.example/feed.txt"),))

    def _redirect_transport(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest"})

    feed_url = "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt"
    res_redir = sync_threat_feeds(
        tmp_path,
        feeds=(("urlhaus", feed_url),),
        transport=httpx.MockTransport(_redirect_transport),
    )
    assert res_redir["urlhaus"]["status"] == "error"
    assert "Redirect blocked" in str(res_redir["urlhaus"]["error_redacted"])

    def _huge_transport(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=("0.0.0.0 evil.example\n" * 50))

    res_huge = sync_threat_feeds(
        tmp_path,
        feeds=(("urlhaus", feed_url),),
        max_bytes=100,
        transport=httpx.MockTransport(_huge_transport),
    )
    assert res_huge["urlhaus"]["status"] == "error"
    assert "exceeded max_bytes" in str(res_huge["urlhaus"]["error_redacted"])


def test_spamhaus_dqs_key_is_never_leaked_and_open_resolver_blocks_fail_closed() -> None:
    secret_key = "dqs-secret-token-xyz123"
    policy = BlacklistPolicy(
        dnsbl_enabled=True,
        dnsbl_zones=("multi.uribl.com",),
        spamhaus_dqs_key=secret_key,
        allow_reserved_test_domains=True,
    )
    assert secret_key not in repr(policy)
    assert sanitize_dnsbl_zone_label(f"{secret_key}.dbl.dq.spamhaus.net") == "spamhaus_dqs"

    now = datetime.now(UTC)
    dnsbl_mock = MockDnsblProvider(
        responses={
            ("phish.example", "spamhaus_dqs"): DnsblZoneQueryResult(
                zone_label="spamhaus_dqs",
                status="listed",
                hits=(
                    BlacklistHit(
                        domain="phish.example",
                        registrable_domain="phish.example",
                        source="dnsbl:spamhaus_dqs",
                        category="phishing",
                        severity="high",
                        detail_redacted="Spamhaus DBL phishing",
                        observed_at_utc=now,
                    ),
                ),
            ),
        }
    )
    svc = DomainBlacklistService(policy, dnsbl_provider=dnsbl_mock, clock=lambda: now)
    res = svc.check_domains(["phish.example"])
    assert secret_key not in res.model_dump_json()
    assert res.hits[0].source == "dnsbl:spamhaus_dqs"

    # Open-resolver administrative blocks must never be classified as listed
    for zone, blocked_ip in (
        ("multi.uribl.com", "127.0.0.1"),
        ("dbl.spamhaus.org", "127.255.255.254"),
        ("dbl.spamhaus.org", "127.255.255.255"),
        ("multi.surbl.org", "127.0.0.1"),
    ):
        status, hits = classify_dnsbl_reply(zone, [blocked_ip])
        assert status == "rate_limited"
        assert hits == []
