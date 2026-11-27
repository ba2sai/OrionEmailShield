"""Verify MIME parsing makes zero network calls and executes zero subprocesses."""

from __future__ import annotations

import os
import socket
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from packages.connectors.base.models import ProviderType
from packages.normalization.domain import normalize_domain
from packages.normalization.mime_parser import BoundedMimeParser

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "mime"


def _forbid(*args: object, **kwargs: object) -> None:
    del args, kwargs
    raise AssertionError("Offline MIME parser attempted forbidden network or process execution!")


def test_parsing_all_fixtures_performs_zero_network_or_subprocess_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid)
    monkeypatch.setattr(subprocess, "Popen", _forbid)
    monkeypatch.setattr(subprocess, "run", _forbid)
    monkeypatch.setattr(os, "system", _forbid)

    parser = BoundedMimeParser()
    received = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)

    for eml_path in sorted(FIXTURES_DIR.glob("*.eml")):
        dto = parser.parse_bytes(
            eml_path.read_bytes(),
            provider=ProviderType.SYNTHETIC,
            tenant_id="tenant-offline",
            mailbox_id="mbx-offline",
            immutable_id=eml_path.name,
            received_at_utc=received,
        )
        assert dto.raw_persisted is False

    norm = normalize_domain("sub.despacho.example")
    assert norm.registrable_domain == "despacho.example"
