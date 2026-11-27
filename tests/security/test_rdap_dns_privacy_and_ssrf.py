"""Security tests for RDAP/DNS confidentiality exclusions, SSRF blocking, and zero network."""

from __future__ import annotations

import socket

import pytest

from packages.analyzers.rdap_dns import (
    DEFAULT_ALLOWED_RDAP_HOSTS,
    DomainIntelService,
    DomainLookupPolicy,
    HttpRdapProvider,
    MockDnsProvider,
    MockRdapProvider,
    SsrfBlockedError,
    is_blocked_ip,
    validate_rdap_endpoint_url,
)


def _forbid_socket(*args: object, **kwargs: object) -> None:
    del args, kwargs
    raise AssertionError("Offline RDAP/DNS test attempted live socket network I/O!")


def test_confidential_internal_ip_and_url_inputs_never_leave_instance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "socket", _forbid_socket)
    monkeypatch.setattr(socket, "create_connection", _forbid_socket)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_socket)

    rdap_mock = MockRdapProvider(default_status="unknown")
    dns_mock = MockDnsProvider(default_status="unknown")
    policy = DomainLookupPolicy(
        confidential_domains=frozenset({"despacho-cliente.example", "caso-reservado.test"}),
        allow_reserved_test_domains=True,
    )
    service = DomainIntelService(
        rdap_provider=rdap_mock,
        dns_provider=dns_mock,
        policy=policy,
    )

    # 1. Confidential domain & subdomain -> skipped_confidential
    c1 = service.lookup_domain("expediente-99.despacho-cliente.example")
    assert c1.overall_status == "skipped_confidential"

    # 2. Internal/non-public TLDs & IP literals -> skipped_non_public
    for non_public in ("intranet.local", "mail.corp.internal", "169.254.169.254", "localhost"):
        res = service.lookup_domain(non_public)
        assert res.overall_status == "skipped_non_public"

    # 3. URL with tokens/paths or email address -> skipped_non_public
    for bad_input in (
        "https://portal.firma.example/doc?token=SECRET_TOKEN",
        "abogado@firma.example",
        "firma.example/reset?auth=123",
    ):
        res = service.lookup_domain(bad_input)
        assert res.overall_status == "skipped_non_public"

    assert rdap_mock.queries_received == []
    assert dns_mock.queries_received == []


def test_default_policy_skips_rfc2606_reserved_domains() -> None:
    rdap_mock = MockRdapProvider(default_status="unknown")
    dns_mock = MockDnsProvider(default_status="unknown")
    service = DomainIntelService(
        rdap_provider=rdap_mock,
        dns_provider=dns_mock,
        policy=DomainLookupPolicy(),  # allow_reserved_test_domains defaults to False
    )

    res = service.lookup_domain("sub.firma.example")
    assert res.overall_status == "skipped_non_public"
    assert res.skip_reason == "reserved_rfc2606_domain"
    assert rdap_mock.queries_received == []


def test_ssrf_blocks_private_loopback_metadata_cgnat_and_untrusted_endpoints() -> None:
    blocked_ips = [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.10.2",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "198.51.100.10",
    ]
    for ip_addr in blocked_ips:
        assert is_blocked_ip(ip_addr) is True, f"Expected blocked IP: {ip_addr}"

    assert is_blocked_ip("1.1.1.1") is False
    assert is_blocked_ip("2606:4700:4700::1111") is False

    bad_urls = [
        "http://rdap.org/domain/firma.example",
        "https://evil-ssrf.example/domain/firma.example",
        "https://user:pass@rdap.org/domain/firma.example",
        "https://rdap.org:8443/domain/firma.example",
        "https://169.254.169.254/latest/meta-data",
    ]
    for url in bad_urls:
        with pytest.raises(SsrfBlockedError):
            validate_rdap_endpoint_url(url, DEFAULT_ALLOWED_RDAP_HOSTS)

    # DNS rebinding simulation: allowed hostname resolves to private/metadata IP
    provider = HttpRdapProvider(
        base_url="https://rdap.org/domain",
        ip_resolver=lambda host: ["169.254.169.254"],
    )
    rebinding = provider.lookup("firma.example", timeout_seconds=1.0)
    assert rebinding.status == "error"
    assert "ssrf_blocked" in rebinding.detail_redacted
