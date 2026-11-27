"""In-memory bounded ZIP archive inspector detecting zip bombs and encrypted entries (S06)."""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass, field
from typing import Literal

from packages.normalization.limits import MimeParserLimits

ArchiveInspectionStatus = Literal[
    "not_applicable",
    "inspected_clean_structure",
    "unanalyzable_encrypted",
    "suspicious_zip_bomb",
    "limit_exceeded",
    "error",
]

_CHUNK_SIZE = 65_536
_ZIP_MAGIC = b"PK\x03\x04"
_EMPTY_ZIP_MAGIC = b"PK\x05\x06"


@dataclass(slots=True)
class ArchiveInspectionResult:
    """Fail-closed inspection outcome for an attachment archive."""

    status: ArchiveInspectionStatus
    entry_count: int = 0
    declared_uncompressed_bytes: int = 0
    actual_uncompressed_bytes: int = 0
    compression_ratio: float = 0.0
    max_nesting_seen: int = 0
    anomalies: list[str] = field(default_factory=list)


def is_zip_candidate(
    raw_bytes: bytes,
    *,
    filename: str | None,
    content_type: str | None,
) -> bool:
    """Detect ZIP candidates by magic bytes, filename extension, or MIME type."""
    if raw_bytes.startswith((_ZIP_MAGIC, _EMPTY_ZIP_MAGIC)):
        return True
    if filename and filename.lower().endswith(".zip"):
        return True
    return bool(
        content_type
        and content_type.lower()
        in {
            "application/zip",
            "application/x-zip-compressed",
            "multipart/x-zip",
        }
    )


def inspect_zip_bytes(
    raw_bytes: bytes,
    limits: MimeParserLimits,
    *,
    _depth: int = 0,
) -> ArchiveInspectionResult:
    """Inspect a ZIP payload strictly in memory using streaming bounds (never writes to disk)."""
    if not raw_bytes:
        return ArchiveInspectionResult(status="error", anomalies=["empty_archive_payload"])

    if _depth > limits.max_archive_nesting_depth:
        return ArchiveInspectionResult(
            status="limit_exceeded",
            max_nesting_seen=_depth,
            anomalies=["archive_nesting_depth_exceeded"],
        )

    anomalies: list[str] = []
    entry_count = 0
    declared_total = 0
    actual_total = 0
    max_nesting_seen = _depth

    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes), mode="r") as archive:
            infos = archive.infolist()
            if len(infos) > limits.max_archive_entries:
                return ArchiveInspectionResult(
                    status="limit_exceeded",
                    entry_count=len(infos),
                    max_nesting_seen=_depth,
                    anomalies=["archive_entry_count_exceeded"],
                )

            for info in infos:
                entry_count += 1
                declared_total += max(0, info.file_size)

                if ".." in info.filename or info.filename.startswith(("/", "\\")):
                    anomalies.append("archive_path_traversal_entry")

                # Bit 0 of flag_bits marks encrypted ZIP entry
                if info.flag_bits & 0x1:
                    return ArchiveInspectionResult(
                        status="unanalyzable_encrypted",
                        entry_count=entry_count,
                        declared_uncompressed_bytes=declared_total,
                        actual_uncompressed_bytes=actual_total,
                        max_nesting_seen=max_nesting_seen,
                        anomalies=[*anomalies, "encrypted_archive_entry"],
                    )

                if declared_total > limits.max_archive_uncompressed_bytes:
                    ratio = declared_total / max(1, len(raw_bytes))
                    return ArchiveInspectionResult(
                        status="suspicious_zip_bomb",
                        entry_count=entry_count,
                        declared_uncompressed_bytes=declared_total,
                        actual_uncompressed_bytes=actual_total,
                        compression_ratio=ratio,
                        max_nesting_seen=max_nesting_seen,
                        anomalies=[*anomalies, "declared_uncompressed_bytes_exceeded"],
                    )

                if info.is_dir():
                    continue

                entry_buffer = bytearray()
                is_nested_candidate = info.filename.lower().endswith(".zip")
                with archive.open(info, mode="r") as member:
                    while True:
                        chunk = member.read(_CHUNK_SIZE)
                        if not chunk:
                            break
                        actual_total += len(chunk)
                        if actual_total > limits.max_archive_uncompressed_bytes:
                            ratio = actual_total / max(1, len(raw_bytes))
                            return ArchiveInspectionResult(
                                status="suspicious_zip_bomb",
                                entry_count=entry_count,
                                declared_uncompressed_bytes=declared_total,
                                actual_uncompressed_bytes=actual_total,
                                compression_ratio=ratio,
                                max_nesting_seen=max_nesting_seen,
                                anomalies=[*anomalies, "actual_uncompressed_bytes_exceeded"],
                            )
                        ratio_now = actual_total / max(1, len(raw_bytes))
                        if (
                            actual_total >= 1_048_576
                            and ratio_now > limits.max_archive_compression_ratio
                        ):
                            return ArchiveInspectionResult(
                                status="suspicious_zip_bomb",
                                entry_count=entry_count,
                                declared_uncompressed_bytes=declared_total,
                                actual_uncompressed_bytes=actual_total,
                                compression_ratio=ratio_now,
                                max_nesting_seen=max_nesting_seen,
                                anomalies=[*anomalies, "compression_ratio_exceeded"],
                            )
                        if (
                            (is_nested_candidate or len(entry_buffer) < 4)
                            and len(entry_buffer) < limits.max_attachment_bytes
                        ):
                            entry_buffer.extend(chunk)

                if bytes(entry_buffer).startswith(_ZIP_MAGIC) or is_nested_candidate:
                    nested = inspect_zip_bytes(
                        bytes(entry_buffer),
                        limits,
                        _depth=_depth + 1,
                    )
                    max_nesting_seen = max(max_nesting_seen, nested.max_nesting_seen)
                    anomalies.extend(nested.anomalies)
                    if nested.status != "inspected_clean_structure":
                        return ArchiveInspectionResult(
                            status=nested.status,
                            entry_count=entry_count,
                            declared_uncompressed_bytes=declared_total,
                            actual_uncompressed_bytes=actual_total,
                            compression_ratio=actual_total / max(1, len(raw_bytes)),
                            max_nesting_seen=max_nesting_seen,
                            anomalies=anomalies,
                        )
    except RuntimeError as exc:
        if "encrypted" in str(exc).lower() or "password" in str(exc).lower():
            return ArchiveInspectionResult(
                status="unanalyzable_encrypted",
                entry_count=entry_count,
                declared_uncompressed_bytes=declared_total,
                actual_uncompressed_bytes=actual_total,
                max_nesting_seen=max_nesting_seen,
                anomalies=[*anomalies, "encrypted_archive_runtime_error"],
            )
        return ArchiveInspectionResult(
            status="error",
            entry_count=entry_count,
            max_nesting_seen=max_nesting_seen,
            anomalies=[*anomalies, "archive_runtime_error"],
        )
    except (zipfile.BadZipFile, EOFError, ValueError):
        return ArchiveInspectionResult(
            status="error",
            entry_count=entry_count,
            max_nesting_seen=max_nesting_seen,
            anomalies=[*anomalies, "corrupt_or_invalid_zip"],
        )

    final_ratio = actual_total / max(1, len(raw_bytes))
    if actual_total >= 1_048_576 and final_ratio > limits.max_archive_compression_ratio:
        return ArchiveInspectionResult(
            status="suspicious_zip_bomb",
            entry_count=entry_count,
            declared_uncompressed_bytes=declared_total,
            actual_uncompressed_bytes=actual_total,
            compression_ratio=final_ratio,
            max_nesting_seen=max_nesting_seen,
            anomalies=[*anomalies, "compression_ratio_exceeded"],
        )

    return ArchiveInspectionResult(
        status="inspected_clean_structure",
        entry_count=entry_count,
        declared_uncompressed_bytes=declared_total,
        actual_uncompressed_bytes=actual_total,
        compression_ratio=final_ratio,
        max_nesting_seen=max_nesting_seen,
        anomalies=anomalies,
    )
