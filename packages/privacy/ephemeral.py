"""Ephemeral raw MIME file lifecycle with deterministic wipe and deletion proof (S10)."""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


@dataclass(slots=True)
class DeletionProof:
    """Verifiable record that an ephemeral raw file was deleted after processing."""

    sha256: str
    byte_length: int
    deleted: bool = False
    verified_absent: bool = False
    deleted_at_utc: datetime | None = None


@contextmanager
def ephemeral_raw_file(
    raw_bytes: bytes,
    *,
    max_bytes: int,
    base_dir: Path | None = None,
) -> Iterator[tuple[Path, DeletionProof]]:
    """Persist raw bytes strictly inside an ephemeral temp file and delete on exit.

    Security notes:
    - Enforces ``max_bytes`` before writing anything to disk.
    - Applies 0o600 permissions on POSIX systems.
    - Overwrites with zeroes and unlinks in ``finally`` even if parsing raises.
    - Updates ``DeletionProof`` so callers can assert verified absence.
    """
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Raw payload ({len(raw_bytes)} bytes) exceeds max_bytes={max_bytes}")

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    proof = DeletionProof(sha256=sha256_hex, byte_length=len(raw_bytes))

    if base_dir is not None:
        base_dir.mkdir(parents=True, exist_ok=True)
        with suppress(OSError):
            os.chmod(base_dir, 0o700)

    fd, raw_path_str = tempfile.mkstemp(
        prefix="orion_raw_",
        suffix=".eml.tmp",
        dir=str(base_dir) if base_dir is not None else None,
    )
    path = Path(raw_path_str)
    try:
        with suppress(OSError):
            os.chmod(path, 0o600)

        with os.fdopen(fd, "wb") as handle:
            handle.write(raw_bytes)
            handle.flush()
            os.fsync(handle.fileno())

        yield path, proof
    finally:
        if path.exists():
            try:
                size = path.stat().st_size
                if size > 0:
                    with path.open("r+b") as handle:
                        handle.seek(0)
                        handle.write(b"\x00" * size)
                        handle.flush()
                        os.fsync(handle.fileno())
            except OSError:
                pass
            path.unlink(missing_ok=True)

        proof.deleted = not path.exists()
        proof.verified_absent = not path.exists()
        proof.deleted_at_utc = datetime.now(UTC)
