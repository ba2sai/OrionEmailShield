"""Unit tests for NormalizedEmailDTO invariants and strict schema validation."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from packages.connectors.base.models import ProviderType
from packages.normalization.dto import (
    AttachmentMetadata,
    ExtractedUrl,
    HeaderSummary,
    NormalizedEmailDTO,
    TrustedAuthSummary,
)


def _sample_dto(**overrides: object) -> NormalizedEmailDTO:
    base: dict[str, object] = {
        "provider": ProviderType.SYNTHETIC,
        "tenant_id": "tenant-1",
        "mailbox_id": "mbx-1",
        "immutable_id": "imm-1",
        "received_at_utc": datetime(2026, 11, 27, 10, 0, tzinfo=UTC),
        "parsed_at_utc": datetime(2026, 11, 27, 10, 0, 1, tzinfo=UTC),
        "raw_size_bytes": 128,
        "raw_sha256": "a" * 64,
        "parse_status": "ok",
        "parts_inspected": 1,
        "max_depth_seen": 0,
        "headers": HeaderSummary(subject="Test"),
    }
    base.update(overrides)
    return NormalizedEmailDTO(**base)  # type: ignore[arg-type]


def test_dto_defaults_never_persist_raw_and_default_auth_unknown() -> None:
    dto = _sample_dto()
    assert dto.raw_persisted is False
    assert dto.trusted_upstream_auth == TrustedAuthSummary(
        source="none",
        spf="unknown",
        dkim="unknown",
        dmarc="unknown",
    )


def test_dto_rejects_raw_persisted_true_and_extra_fields() -> None:
    with pytest.raises(ValidationError):
        _sample_dto(raw_persisted=True)

    with pytest.raises(ValidationError):
        _sample_dto(raw_mime=b"should-never-exist")

    with pytest.raises(ValidationError):
        AttachmentMetadata(
            filename="doc.pdf",
            content_type="application/pdf",
            size_bytes=10,
            sha256="b" * 64,
            content_bytes=b"forbidden",  # type: ignore[call-arg]
        )


def test_extracted_url_schema_forbids_raw_query_storage() -> None:
    with pytest.raises(ValidationError):
        ExtractedUrl(
            scheme="https",
            host_ascii="portal.firma.example",
            query="token=123",  # type: ignore[call-arg]
        )
