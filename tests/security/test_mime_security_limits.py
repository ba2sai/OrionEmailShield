"""Negative security tests for MIME parser limits, zip bombs, encrypted zips, and fail-closed."""

from __future__ import annotations

import io
import zipfile
from datetime import UTC, datetime
from email.message import EmailMessage

from packages.connectors.base.models import ProviderType
from packages.normalization.archive_guard import inspect_zip_bytes
from packages.normalization.limits import MimeParserLimits
from packages.normalization.mime_parser import BoundedMimeParser


def _wrap_zip_as_eml(zip_bytes: bytes, filename: str = "payload.zip") -> bytes:
    msg = EmailMessage()
    msg["From"] = "sender@archivo-prueba.example"
    msg["To"] = "recepcion@despacho-prueba.example"
    msg["Subject"] = "Archivo sintetico"
    msg.set_content("Ver adjunto.")
    msg.add_attachment(
        zip_bytes,
        maintype="application",
        subtype="zip",
        filename=filename,
    )
    return msg.as_bytes()


def test_oversized_raw_mime_fails_closed() -> None:
    limits = MimeParserLimits(max_raw_bytes=1024)
    parser = BoundedMimeParser(limits=limits)
    oversized = b"From: a@example.com\r\nSubject: Big\r\n\r\n" + (b"A" * 2048)

    dto = parser.parse_bytes(
        oversized,
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-sec",
        mailbox_id="mbx-sec",
        immutable_id="msg-big",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    assert dto.parse_status == "failed"
    assert "raw_size_limit_exceeded" in dto.anomalies
    assert dto.raw_persisted is False


def test_max_parts_limit_fails_closed_as_partial() -> None:
    limits = MimeParserLimits(max_parts=3)
    parser = BoundedMimeParser(limits=limits)

    msg = EmailMessage()
    msg["From"] = "sender@partes.example"
    msg["To"] = "dest@despacho-prueba.example"
    msg["Subject"] = "Many parts"
    msg.set_content("Parte texto")
    for idx in range(6):
        msg.add_attachment(
            f"data-{idx}".encode(),
            maintype="text",
            subtype="plain",
            filename=f"f{idx}.txt",
        )

    dto = parser.parse_bytes(
        msg.as_bytes(),
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-sec",
        mailbox_id="mbx-sec",
        immutable_id="msg-parts",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    assert dto.parse_status == "partial_limit_exceeded"
    assert "max_parts_exceeded" in dto.anomalies


def test_max_nesting_depth_limit_fails_closed() -> None:
    limits = MimeParserLimits(max_nesting_depth=2)
    parser = BoundedMimeParser(limits=limits)

    inner = EmailMessage()
    inner.set_content("Contenido profundo")
    current = inner
    for _ in range(4):
        outer = EmailMessage()
        outer.make_mixed()
        outer.attach(current)
        current = outer
    current["From"] = "sender@anidado.example"
    current["Subject"] = "Deep MIME"

    dto = parser.parse_bytes(
        current.as_bytes(),
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-sec",
        mailbox_id="mbx-sec",
        immutable_id="msg-depth",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    assert dto.parse_status == "partial_limit_exceeded"
    assert "max_nesting_depth_exceeded" in dto.anomalies


def test_controlled_in_memory_zip_bomb_is_detected() -> None:
    # Small compressed payload expanding past configured limit & compression ratio
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.txt", b"\x00" * 2_000_000)
    zip_bytes = buf.getvalue()

    limits = MimeParserLimits(
        max_archive_uncompressed_bytes=500_000,
        max_archive_compression_ratio=20.0,
    )
    dto = BoundedMimeParser(limits=limits).parse_bytes(
        _wrap_zip_as_eml(zip_bytes, "bomb.zip"),
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-sec",
        mailbox_id="mbx-sec",
        immutable_id="msg-zipbomb",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    assert dto.parse_status == "partial_limit_exceeded"
    assert len(dto.attachments) == 1
    assert dto.attachments[0].archive_inspection_status == "suspicious_zip_bomb"
    assert "archive_suspicious_zip_bomb" in dto.anomalies


def test_encrypted_or_corrupt_zip_never_marked_clean() -> None:
    # Build minimal ZIP and set general purpose bit flag 0 (encrypted)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("secret.txt", b"confidential")
    raw_zip = bytearray(buf.getvalue())
    # Local file header flag at offset 6..8 and central directory flag: set bit 0 on local header
    raw_zip[6] = raw_zip[6] | 0x01
    cd_offset = raw_zip.find(b"PK\x01\x02")
    assert cd_offset != -1
    raw_zip[cd_offset + 8] = raw_zip[cd_offset + 8] | 0x01

    limits = MimeParserLimits()
    res = inspect_zip_bytes(bytes(raw_zip), limits)
    assert res.status == "unanalyzable_encrypted"

    corrupt = inspect_zip_bytes(b"PK\x03\x04CORRUPTED_BYTES", limits)
    assert corrupt.status == "error"


def test_zip_path_traversal_entry_is_flagged_without_disk_write() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../etc/passwd", b"not-written-to-disk")
    res = inspect_zip_bytes(buf.getvalue(), MimeParserLimits())
    assert "archive_path_traversal_entry" in res.anomalies


def test_zip_entry_count_and_nesting_depth_limits() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for idx in range(5):
            zf.writestr(f"f{idx}.txt", b"ok")
    res_entries = inspect_zip_bytes(buf.getvalue(), MimeParserLimits(max_archive_entries=2))
    assert res_entries.status == "limit_exceeded"
    assert "archive_entry_count_exceeded" in res_entries.anomalies

    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("leaf.txt", b"leaf")
    nested = inner.getvalue()
    for lvl in range(3):
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr(f"layer{lvl}.zip", nested)
        nested = outer.getvalue()

    res_depth = inspect_zip_bytes(nested, MimeParserLimits(max_archive_nesting_depth=1))
    assert res_depth.status == "limit_exceeded"
    assert "archive_nesting_depth_exceeded" in res_depth.anomalies


def test_oversized_attachment_and_parse_timeout_fail_closed(monkeypatch: object) -> None:
    import time

    import pytest

    assert isinstance(monkeypatch, pytest.MonkeyPatch)

    msg = EmailMessage()
    msg["From"] = "sender@limites.example"
    msg["To"] = "dest@despacho-prueba.example"
    msg["Subject"] = "Oversized attachment"
    msg.set_content("Texto corto")
    msg.add_attachment(
        b"X" * 5000,
        maintype="application",
        subtype="octet-stream",
        filename="big.bin",
    )

    dto_att = BoundedMimeParser(
        limits=MimeParserLimits(max_attachment_bytes=1024)
    ).parse_bytes(
        msg.as_bytes(),
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-sec",
        mailbox_id="mbx-sec",
        immutable_id="msg-big-att",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    assert dto_att.parse_status == "partial_limit_exceeded"
    assert dto_att.attachments[0].truncated_or_skipped is True
    assert "attachment_size_limit_exceeded" in dto_att.anomalies

    ticks = iter([0.0, 10.0, 10.0])
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks, 10.0))
    dto_timeout = BoundedMimeParser(
        limits=MimeParserLimits(max_parse_seconds=1.0)
    ).parse_bytes(
        msg.as_bytes(),
        provider=ProviderType.SYNTHETIC,
        tenant_id="tenant-sec",
        mailbox_id="mbx-sec",
        immutable_id="msg-timeout",
        received_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
    )
    assert dto_timeout.parse_status == "partial_limit_exceeded"
    assert "parse_time_budget_exceeded" in dto_timeout.anomalies

