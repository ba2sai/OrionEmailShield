"""Hard limits for bounded hostile MIME and archive processing (S06)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class MimeParserLimits(BaseModel):
    """Immutable safety boundaries enforced during MIME parsing and inspection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_raw_bytes: int = Field(default=25_000_000, ge=1024, le=100_000_000)
    max_parts: int = Field(default=100, ge=1, le=2000)
    max_nesting_depth: int = Field(default=10, ge=1, le=50)
    max_attachment_bytes: int = Field(default=15_000_000, ge=1024, le=50_000_000)
    max_text_chars: int = Field(default=200_000, ge=100, le=2_000_000)
    max_html_bytes: int = Field(default=2_000_000, ge=256, le=20_000_000)
    max_urls: int = Field(default=200, ge=1, le=2000)
    max_archive_entries: int = Field(default=200, ge=1, le=5000)
    max_archive_uncompressed_bytes: int = Field(default=50_000_000, ge=1024, le=200_000_000)
    max_archive_compression_ratio: float = Field(default=100.0, ge=1.0, le=1000.0)
    max_archive_nesting_depth: int = Field(default=3, ge=0, le=10)
    max_parse_seconds: float = Field(default=5.0, gt=0.01, le=60.0)
