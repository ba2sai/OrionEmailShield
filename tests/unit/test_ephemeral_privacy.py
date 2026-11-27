"""Unit tests for privacy ephemeral raw file handling and deletion proof."""

from __future__ import annotations

from pathlib import Path

import pytest

from packages.privacy import ephemeral_raw_file


def test_ephemeral_raw_file_writes_hashes_and_verifies_deletion(tmp_path: Path) -> None:
    payload = b"From: a@example.com\r\nSubject: Ephemeral\r\n\r\nBody"
    observed_path: Path | None = None

    with ephemeral_raw_file(payload, max_bytes=4096, base_dir=tmp_path) as (raw_path, proof):
        observed_path = raw_path
        assert raw_path.exists()
        assert raw_path.read_bytes() == payload
        assert proof.deleted is False
        assert proof.verified_absent is False
        assert proof.byte_length == len(payload)

    assert observed_path is not None
    assert not observed_path.exists()
    assert proof.deleted is True
    assert proof.verified_absent is True
    assert proof.deleted_at_utc is not None
    assert list(tmp_path.iterdir()) == []


def test_ephemeral_raw_file_deletes_even_on_exception(tmp_path: Path) -> None:
    payload = b"From: b@example.org\r\n\r\nFail inside context"
    observed_path: Path | None = None

    with (
        pytest.raises(RuntimeError, match="simulated crash"),
        ephemeral_raw_file(payload, max_bytes=4096, base_dir=tmp_path) as (raw_path, proof),
    ):
        observed_path = raw_path
        assert raw_path.exists()
        raise RuntimeError("simulated crash")

    assert observed_path is not None
    assert not observed_path.exists()
    assert proof.deleted is True
    assert proof.verified_absent is True


def test_ephemeral_raw_file_rejects_oversized_payload(tmp_path: Path) -> None:
    with (
        pytest.raises(ValueError, match="exceeds max_bytes"),
        ephemeral_raw_file(b"x" * 100, max_bytes=50, base_dir=tmp_path),
    ):
        pass
    assert list(tmp_path.iterdir()) == []
