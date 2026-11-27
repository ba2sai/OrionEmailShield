"""Privacy, confidentiality, and SSRF validation policies for RDAP/DNS lookups (S05/S10)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from packages.analyzers.rdap_dns.models import LookupStatus
from packages.normalization.domain import normalize_domain

_INTERNAL_OR_NON_PUBLIC_TLDS = frozenset(
    {"local", "internal", "lan", "corp", "home", "arpa", "localhost", "invalid"}
)
_RFC2606_TEST_TLDS = frozenset({"example", "test"})
_RFC2606_TEST_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_AWS_V6_METADATA = ipaddress.ip_address("fd00:ec2::254")
_FORBIDDEN_INPUT_MARKERS = ("://", "/", "?", "#", "@")

DEFAULT_ALLOWED_RDAP_HOSTS: frozenset[str] = frozenset(
    {
        "rdap.org",
        "rdap.verisign.com",
        "rdap.arin.net",
        "rdap.ripe.net",
        "rdap.apnic.net",
        "rdap.lacnic.net",
        "rdap.afrinic.net",
    }
)


class SsrfBlockedError(PermissionError):
    """Raised when an RDAP endpoint violates HTTPS, allowlist, or non-private IP rules (S05)."""


@dataclass(frozen=True, slots=True)
class DomainLookupPolicy:
    """Configuration bounding passive RDAP/DNS lookups and protecting client confidentiality."""

    confidential_domains: frozenset[str] = field(default_factory=frozenset)
    allow_reserved_test_domains: bool = False
    allowed_rdap_hosts: frozenset[str] = field(default_factory=lambda: DEFAULT_ALLOWED_RDAP_HOSTS)
    timeout_seconds: float = 3.0
    positive_ttl_seconds: int = 86_400
    negative_ttl_seconds: int = 900
    rate_limit_max_requests: int = 30
    rate_limit_window_seconds: float = 60.0


def is_blocked_ip(ip_text: str) -> bool:
    """Return True if IP is private, loopback, link-local, metadata, CGNAT, ULA, or reserved."""
    try:
        addr = ipaddress.ip_address(ip_text.strip("[]"))
    except ValueError:
        return True

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return is_blocked_ip(str(addr.ipv4_mapped))

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return True

    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        return True

    return isinstance(addr, ipaddress.IPv6Address) and addr == _AWS_V6_METADATA


def validate_rdap_endpoint_url(
    url: str,
    allowed_hosts: frozenset[str],
    *,
    resolved_ips: list[str] | None = None,
) -> None:
    """Validate RDAP endpoint URL against strict HTTPS, allowlist, and anti-SSRF IP rules."""
    from urllib.parse import urlsplit

    parts = urlsplit(url.strip())
    if parts.scheme.lower() != "https":
        raise SsrfBlockedError("RDAP endpoint must use HTTPS.")
    if parts.username or parts.password:
        raise SsrfBlockedError("RDAP endpoint must not embed credentials.")
    if parts.port not in (None, 443):
        raise SsrfBlockedError("RDAP endpoint must use standard port 443.")

    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SsrfBlockedError("RDAP endpoint is missing a hostname.")

    try:
        ipaddress.ip_address(host.strip("[]"))
        raise SsrfBlockedError("RDAP endpoint host must not be a raw IP literal.")
    except ValueError:
        pass

    normalized_allow = {h.strip().lower().rstrip(".") for h in allowed_hosts}
    if host not in normalized_allow:
        raise SsrfBlockedError(f"RDAP host '{host}' is not in allowed_rdap_hosts.")

    if resolved_ips is not None:
        for ip_item in resolved_ips:
            if is_blocked_ip(ip_item):
                raise SsrfBlockedError("RDAP host resolved to a blocked/non-public IP range.")


def _matches_domain_or_subdomain(domain: str, candidate: str) -> bool:
    clean = candidate.strip().lower().rstrip(".")
    if not clean:
        return False
    return domain == clean or domain.endswith(f".{clean}")


def evaluate_domain_eligibility(
    raw_input: str,
    policy: DomainLookupPolicy,
) -> tuple[str, str | None, LookupStatus | None, str]:
    """Validate input, normalize to registrable domain, and enforce confidentiality exclusions.

    Returns (normalized_ascii_or_empty, registrable_domain_or_none, skip_status_or_none, reason).
    """
    stripped = raw_input.strip()
    if (
        not stripped
        or any(ch.isspace() for ch in stripped)
        or any(marker in stripped for marker in _FORBIDDEN_INPUT_MARKERS)
    ):
        return "", None, "skipped_non_public", "input_must_be_domain_only_not_url_or_email"

    norm = normalize_domain(stripped)
    if norm.normalization_error == "ip_literal_domain":
        return norm.ascii_domain, None, "skipped_non_public", "ip_literal_not_eligible"
    if norm.normalization_error or not norm.ascii_domain:
        return "", None, "skipped_non_public", norm.normalization_error or "invalid_domain"

    ascii_domain = norm.ascii_domain
    registrable = norm.registrable_domain
    labels = ascii_domain.split(".")
    tld = labels[-1] if labels else ""

    for conf in policy.confidential_domains:
        if _matches_domain_or_subdomain(ascii_domain, conf) or (
            registrable is not None and _matches_domain_or_subdomain(registrable, conf)
        ):
            return ascii_domain, registrable, "skipped_confidential", "confidential_domain_excluded"

    if tld in _INTERNAL_OR_NON_PUBLIC_TLDS or len(labels) < 2:
        return ascii_domain, registrable, "skipped_non_public", "internal_or_non_public_domain"

    if not policy.allow_reserved_test_domains and (
        tld in _RFC2606_TEST_TLDS or registrable in _RFC2606_TEST_DOMAINS
    ):
        return ascii_domain, registrable, "skipped_non_public", "reserved_rfc2606_domain"

    if registrable is None:
        return ascii_domain, None, "skipped_non_public", "unrecognized_public_suffix"

    return ascii_domain, registrable, None, "eligible"
