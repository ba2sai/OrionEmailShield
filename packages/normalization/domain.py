"""Offline domain normalization with IDNA/punycode, Public Suffix List, and mixed-script checks."""

from __future__ import annotations

import ipaddress
import unicodedata
from dataclasses import dataclass
from functools import lru_cache

import idna
import publicsuffix2

_RESERVED_SYNTHETIC_TLDS = frozenset({"example", "test", "invalid", "localhost"})


@dataclass(frozen=True, slots=True)
class NormalizedDomain:
    """Normalized domain metadata produced strictly offline."""

    raw: str
    ascii_domain: str
    unicode_domain: str
    registrable_domain: str | None
    is_idn: bool
    has_mixed_scripts: bool
    normalization_error: str | None = None


@lru_cache(maxsize=1)
def _get_psl() -> publicsuffix2.PublicSuffixList:
    return publicsuffix2.PublicSuffixList()


def _detect_label_scripts(domain_unicode: str) -> bool:
    """Return True if any label mixes distinct alphabetic scripts (e.g., Latin + Cyrillic)."""
    all_scripts: set[str] = set()
    for label in domain_unicode.split("."):
        label_scripts: set[str] = set()
        for ch in label:
            if not ch.isalpha():
                continue
            name = unicodedata.name(ch, "")
            script = name.split(" ", 1)[0] if name else "UNKNOWN"
            label_scripts.add(script)
            all_scripts.add(script)
        if len(label_scripts) > 1:
            return True
    return bool("LATIN" in all_scripts and len(all_scripts) > 1)


def _is_ip_literal(value: str) -> bool:
    stripped = value.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def normalize_domain(raw_domain: str) -> NormalizedDomain:
    """Normalize a domain offline using IDNA UTS-46 and the vendored Public Suffix List."""
    raw = raw_domain.strip()
    cleaned = raw.rstrip(".").lower()

    if not cleaned or any(ch.isspace() for ch in cleaned) or ".." in cleaned:
        return NormalizedDomain(
            raw=raw_domain,
            ascii_domain="",
            unicode_domain="",
            registrable_domain=None,
            is_idn=False,
            has_mixed_scripts=False,
            normalization_error="invalid_domain_syntax",
        )

    if _is_ip_literal(cleaned):
        return NormalizedDomain(
            raw=raw_domain,
            ascii_domain=cleaned,
            unicode_domain=cleaned,
            registrable_domain=None,
            is_idn=False,
            has_mixed_scripts=False,
            normalization_error="ip_literal_domain",
        )

    mixed_before_idna = _detect_label_scripts(cleaned)

    try:
        ascii_domain = idna.encode(cleaned, uts46=True).decode("ascii").lower()
    except idna.IDNAError:
        try:
            ascii_domain = cleaned.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return NormalizedDomain(
                raw=raw_domain,
                ascii_domain=cleaned if cleaned.isascii() else "",
                unicode_domain=cleaned,
                registrable_domain=None,
                is_idn=not cleaned.isascii(),
                has_mixed_scripts=mixed_before_idna,
                normalization_error="idna_encoding_failed",
            )

    try:
        unicode_domain = idna.decode(ascii_domain).lower()
    except idna.IDNAError:
        try:
            unicode_domain = ascii_domain.encode("ascii").decode("idna").lower()
        except UnicodeError:
            unicode_domain = ascii_domain

    has_mixed_scripts = mixed_before_idna or _detect_label_scripts(unicode_domain)
    is_idn = ("xn--" in ascii_domain) or (ascii_domain != unicode_domain)

    psl = _get_psl()
    parts = ascii_domain.split(".")
    tld = psl.get_tld(ascii_domain, wildcard=True, strict=True)
    registrable: str | None
    if tld is not None:
        registrable = psl.get_sld(ascii_domain, wildcard=True, strict=True)
    elif len(parts) >= 2 and parts[-1] in _RESERVED_SYNTHETIC_TLDS:
        registrable = ".".join(parts[-2:])
    else:
        registrable = None

    return NormalizedDomain(
        raw=raw_domain,
        ascii_domain=ascii_domain,
        unicode_domain=unicode_domain,
        registrable_domain=registrable,
        is_idn=is_idn,
        has_mixed_scripts=has_mixed_scripts,
        normalization_error=None,
    )
