"""Email normalization, bounded MIME parsing, IDNA/PSL, and archive inspection."""

from packages.normalization.archive_guard import (
    ArchiveInspectionResult,
    ArchiveInspectionStatus,
    inspect_zip_bytes,
)
from packages.normalization.domain import NormalizedDomain, normalize_domain
from packages.normalization.dto import (
    AttachmentMetadata,
    EmailAddressRef,
    ExtractedUrl,
    HeaderSummary,
    NormalizedEmailDTO,
    ParseStatus,
    TrustedAuthSummary,
)
from packages.normalization.limits import MimeParserLimits
from packages.normalization.mime_parser import BoundedMimeParser

__all__ = [
    "ArchiveInspectionResult",
    "ArchiveInspectionStatus",
    "AttachmentMetadata",
    "BoundedMimeParser",
    "EmailAddressRef",
    "ExtractedUrl",
    "HeaderSummary",
    "MimeParserLimits",
    "NormalizedDomain",
    "NormalizedEmailDTO",
    "ParseStatus",
    "TrustedAuthSummary",
    "inspect_zip_bytes",
    "normalize_domain",
]
