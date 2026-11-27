"""Ephemeral raw MIME file lifecycle with deterministic wipe and deletion proof (S10)."""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path


@dataclass(slots=True)
class DeletionProof:
    """Verifiable record that an ephemeral raw file was deleted after processing."""

    sha256: str
    byte_length: int
    deleted: bool = False
    verified_absent: bool = False
    deleted_at_utc: datetime | None = None


@dataclass(frozen=True, slots=True)
class EphemeralPurgeReport:
    """Summary of expired ephemeral raw MIME files scrubbed by TTL cleanup (S10)."""

    scanned_count: int
    deleted_count: int
    skipped_symlinks: int
    bytes_wiped: int
    purged_at_utc: datetime


def _secure_wipe_and_unlink(path: Path) -> int:
    """Overwrite file contents with zeroes, fsync, and unlink without following symlinks."""
    if not path.exists() or path.is_symlink():
        return 0
    size = 0
    try:
        size = path.stat().st_size
        if size > 0:
            with path.open("r+b") as handle:
                handle.seek(0)
                handle.write(b"\x00" * size)
                handle.flush()
                os.fsync(handle.fileno())
    except OSError:
        size = 0
    path.unlink(missing_ok=True)
    return size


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
        _secure_wipe_and_unlink(path)

        proof.deleted = not path.exists()
        proof.verified_absent = not path.exists()
        proof.deleted_at_utc = datetime.now(UTC)


def purge_expired_ephemeral_files(
    base_dir: Path,
    *,
    max_age_hours: float = 24.0,
    now_utc: datetime | None = None,
) -> EphemeralPurgeReport:
    """Securely wipe and remove stale ephemeral raw files older than ``max_age_hours`` (S10)."""
    if max_age_hours < 0:
        raise ValueError("max_age_hours must be >= 0.")

    now = now_utc or datetime.now(UTC)
    if not base_dir.exists():
        return EphemeralPurgeReport(
            scanned_count=0,
            deleted_count=0,
            skipped_symlinks=0,
            bytes_wiped=0,
            purged_at_utc=now,
        )

    cutoff = now - timedelta(hours=max_age_hours)
    scanned = 0
    deleted = 0
    skipped_symlinks = 0
    bytes_wiped = 0

    for entry in base_dir.glob("orion_raw_*.eml.tmp"):
        if entry.is_symlink():
            skipped_symlinks += 1
            continue
        if not entry.is_file():
            continue
        scanned += 1
        mtime = datetime.fromtimestamp(entry.stat().st_mtime, tz=UTC)
        if mtime <= cutoff:
            wiped = _secure_wipe_and_unlink(entry)
            if not entry.exists():
                deleted += 1
                bytes_wiped += wiped

    return EphemeralPurgeReport(
        scanned_count=scanned,
        deleted_count=deleted,
        skipped_symlinks=skipped_symlinks,
        bytes_wiped=bytes_wiped,
        purged_at_utc=now,
    )
