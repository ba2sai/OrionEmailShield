"""Passive DNSBL query provider, strict return-code classifier, and offline mocks."""

from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import dns.exception
import dns.resolver
from pydantic import BaseModel, ConfigDict

from packages.analyzers.blacklists.models import (
    BlacklistHit,
    BlacklistLookupStatus,
    BlacklistSeverity,
)
from packages.privacy.redaction import redact_sensitive_text


def sanitize_dnsbl_zone_label(zone: str) -> str:
    """Return a safe public label for a DNSBL zone without leaking DQS keys."""
    clean = zone.strip().lower().rstrip(".")
    if clean.endswith(".dbl.dq.spamhaus.net"):
        return "spamhaus_dqs"
    if "." in clean and "spamhaus" in clean and clean != "dbl.spamhaus.org":
        return "spamhaus_dqs"
    return clean or "unknown_dnsbl"


def classify_dnsbl_reply(
    zone: str,
    ipv4_answers: list[str],
) -> tuple[BlacklistLookupStatus, list[tuple[str, BlacklistSeverity, str]]]:
    """Classify DNSBL A-record answers strictly, avoiding open-resolver false positives."""
    parsed_ips: list[tuple[str, tuple[int, int, int, int]]] = []
    for raw in ipv4_answers:
        try:
            ip_obj = ipaddress.IPv4Address(raw.strip())
        except ValueError:
            continue
        octets = tuple(int(part) for part in str(ip_obj).split("."))
        if len(octets) == 4 and octets[0] == 127:
            parsed_ips.append((str(ip_obj), (octets[0], octets[1], octets[2], octets[3])))

    if not parsed_ips:
        return "not_listed", []

    zone_label = sanitize_dnsbl_zone_label(zone)

    # Reject open-resolver/rate-limit block codes immediately across all zones
    for ip_str, octets in parsed_ips:
        if octets[1] == 255 and octets[2] == 255:
            return "rate_limited", []
        if ip_str == "127.0.0.1":
            return "rate_limited", []

    hits: list[tuple[str, BlacklistSeverity, str]] = []
    if "uribl.com" in zone_label:
        for ip_str, octets in parsed_ips:
            if octets[1] != 0 or octets[2] != 0:
                continue
            code = octets[3]
            if code & 2:
                hits.append(("uribl_black", "high", f"URIBL black ({ip_str})"))
            if code & 8:
                hits.append(("uribl_red", "high", f"URIBL red ({ip_str})"))
            if code & 4:
                hits.append(("uribl_grey", "medium", f"URIBL grey ({ip_str})"))
        return ("listed", hits) if hits else ("not_listed", [])

    if "spamhaus" in zone_label:
        spamhaus_map: dict[int, tuple[str, BlacklistSeverity, str]] = {
            2: ("spam", "medium", "Spamhaus DBL spam domain (127.0.1.2)"),
            4: ("phishing", "high", "Spamhaus DBL phishing domain (127.0.1.4)"),
            5: ("malware", "high", "Spamhaus DBL malware domain (127.0.1.5)"),
            6: ("botnet_c2", "high", "Spamhaus DBL botnet C2 domain (127.0.1.6)"),
            102: ("abused_spam", "medium", "Spamhaus DBL abused spam redirector (127.0.1.102)"),
            103: ("abused_spambot", "medium", "Spamhaus DBL abused domain (127.0.1.103)"),
            104: ("abused_phish", "high", "Spamhaus DBL abused legit phish (127.0.1.104)"),
            105: ("abused_malware", "high", "Spamhaus DBL abused legit malware (127.0.1.105)"),
            106: ("abused_botnet", "high", "Spamhaus DBL abused legit C2 (127.0.1.106)"),
        }
        for _ip_str, octets in parsed_ips:
            if octets[1] == 0 and octets[2] == 1 and octets[3] in spamhaus_map:
                hits.append(spamhaus_map[octets[3]])
        return ("listed", hits) if hits else ("not_listed", [])

    if "surbl.org" in zone_label:
        surbl_bits: tuple[tuple[int, str, BlacklistSeverity, str], ...] = (
            (128, "cracked", "high", "SURBL cracked host (bit 128)"),
            (16, "malware", "high", "SURBL malware (bit 16)"),
            (8, "phishing", "high", "SURBL phishing (bit 8)"),
            (64, "abuse", "medium", "SURBL abuse (bit 64)"),
            (4, "ws", "medium", "SURBL ws spam (bit 4)"),
            (2, "sc", "medium", "SURBL SpamCop (bit 2)"),
        )
        for _ip_str, octets in parsed_ips:
            if octets[1] != 0 or octets[2] != 0:
                continue
            code = octets[3]
            for bit, cat, sev, desc in surbl_bits:
                if code & bit:
                    hits.append((cat, sev, desc))
        return ("listed", hits) if hits else ("not_listed", [])

    for ip_str, octets in parsed_ips:
        if octets[1] == 0 and octets[2] in (0, 1):
            hits.append(("dnsbl_listed", "medium", f"Listed in {zone_label} ({ip_str})"))
    return ("listed", hits) if hits else ("not_listed", [])


class DnsblZoneQueryResult(BaseModel):
    """Single cached/un-cached DNSBL query outcome for one domain & zone."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    zone_label: str
    status: BlacklistLookupStatus
    hits: tuple[BlacklistHit, ...] = ()
    detail_redacted: str = ""
    from_cache: bool = False


class DnsblProvider(ABC):
    """Abstract DNSBL lookup interface (receives only eligible registrable domains)."""

    @abstractmethod
    def lookup(
        self,
        registrable_domain: str,
        zone: str,
        *,
        timeout_seconds: float,
    ) -> DnsblZoneQueryResult:
        """Query DNSBL `zone` for `registrable_domain`."""


class DnspythonDnsblProvider(DnsblProvider):
    """Bounded passive DNSBL A-record lookup using dnspython with key redaction."""

    def __init__(
        self,
        *,
        resolver_factory: Callable[[], Any] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._resolver_factory = resolver_factory or dns.resolver.Resolver
        self._clock = clock or (lambda: datetime.now(UTC))

    def lookup(
        self,
        registrable_domain: str,
        zone: str,
        *,
        timeout_seconds: float,
    ) -> DnsblZoneQueryResult:
        now = self._clock()
        clean_zone = zone.strip().lower().rstrip(".")
        zone_label = sanitize_dnsbl_zone_label(clean_zone)
        qname = f"{registrable_domain}.{clean_zone}"
        resolver = self._resolver_factory()
        resolver.timeout = timeout_seconds
        resolver.lifetime = timeout_seconds

        try:
            answers = resolver.resolve(qname, "A", lifetime=timeout_seconds)
            ipv4s = [str(rdata).strip() for rdata in answers]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return DnsblZoneQueryResult(
                zone_label=zone_label,
                status="not_listed",
            )
        except dns.exception.Timeout:
            return DnsblZoneQueryResult(
                zone_label=zone_label,
                status="timeout",
                detail_redacted=f"dnsbl_timeout:{zone_label}",
            )
        except dns.resolver.NoNameservers:
            return DnsblZoneQueryResult(
                zone_label=zone_label,
                status="error",
                detail_redacted=f"dnsbl_no_nameservers:{zone_label}",
            )
        except Exception as exc:
            err_clean = redact_sensitive_text(str(exc)).replace(clean_zone, zone_label)
            return DnsblZoneQueryResult(
                zone_label=zone_label,
                status="error",
                detail_redacted=f"dnsbl_error:{zone_label}:{err_clean}"[:256],
            )

        status, decoded_hits = classify_dnsbl_reply(clean_zone, ipv4s)
        if status == "rate_limited":
            return DnsblZoneQueryResult(
                zone_label=zone_label,
                status="rate_limited",
                detail_redacted=f"dnsbl_blocked_or_rate_limited:{zone_label}",
            )

        hits = tuple(
            BlacklistHit(
                domain=registrable_domain,
                registrable_domain=registrable_domain,
                source=f"dnsbl:{zone_label}",
                category=cat,
                severity=sev,
                detail_redacted=desc,
                observed_at_utc=now,
            )
            for cat, sev, desc in decoded_hits
        )
        return DnsblZoneQueryResult(
            zone_label=zone_label,
            status="listed" if hits else "not_listed",
            hits=hits,
        )


class MockDnsblProvider(DnsblProvider):
    """Offline mock DNSBL provider recording every `(domain, zone_label)` query."""

    def __init__(
        self,
        responses: dict[tuple[str, str], DnsblZoneQueryResult] | None = None,
        *,
        default_status: BlacklistLookupStatus = "not_listed",
        raise_exc: Exception | None = None,
    ) -> None:
        self._responses = responses or {}
        self._default_status = default_status
        self._raise_exc = raise_exc
        self.queries_received: list[tuple[str, str]] = []

    def lookup(
        self,
        registrable_domain: str,
        zone: str,
        *,
        timeout_seconds: float,
    ) -> DnsblZoneQueryResult:
        del timeout_seconds
        zone_label = sanitize_dnsbl_zone_label(zone)
        self.queries_received.append((registrable_domain, zone_label))
        if self._raise_exc is not None:
            raise self._raise_exc
        if (registrable_domain, zone_label) in self._responses:
            return self._responses[(registrable_domain, zone_label)]
        detail = "" if self._default_status == "not_listed" else f"mock:{self._default_status}"
        return DnsblZoneQueryResult(
            zone_label=zone_label,
            status=self._default_status,
            detail_redacted=detail,
        )
