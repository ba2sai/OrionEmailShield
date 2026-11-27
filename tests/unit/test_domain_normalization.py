"""Unit tests for offline IDNA/PSL domain normalization and mixed-script homograph checks."""

from __future__ import annotations

from packages.normalization.domain import normalize_domain


def test_normalize_standard_and_multi_label_psl_domains() -> None:
    res = normalize_domain("Mail.Sub.Abogados.CO.UK.")
    assert res.normalization_error is None
    assert res.ascii_domain == "mail.sub.abogados.co.uk"
    assert res.registrable_domain == "abogados.co.uk"
    assert res.is_idn is False
    assert res.has_mixed_scripts is False


def test_normalize_reserved_rfc2606_domains() -> None:
    res = normalize_domain("portal.firma-cliente.example")
    assert res.normalization_error is None
    assert res.ascii_domain == "portal.firma-cliente.example"
    assert res.registrable_domain == "firma-cliente.example"


def test_normalize_idn_and_detect_mixed_script_homograph() -> None:
    # 'а' is Cyrillic small letter a (U+0430)
    homograph = normalize_domain("ex\u0430mple-legal.test")
    assert homograph.has_mixed_scripts is True
    assert homograph.is_idn is True
    assert homograph.ascii_domain.startswith("xn--")
    assert homograph.registrable_domain == "ex\u0430mple-legal.test" or (
        homograph.registrable_domain is not None
        and homograph.registrable_domain.startswith("xn--")
    )


def test_normalize_rejects_malformed_and_ip_literal_domains() -> None:
    bad = normalize_domain("bad..domain.example")
    assert bad.normalization_error == "invalid_domain_syntax"

    ip_dom = normalize_domain("127.0.0.1")
    assert ip_dom.normalization_error == "ip_literal_domain"
    assert ip_dom.registrable_domain is None
