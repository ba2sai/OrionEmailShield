"""Typed runtime configuration for the Orion Email Shield API stub."""

from __future__ import annotations

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ApiSettings(BaseSettings):
    """Fail-safe runtime settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="ORION_",
        extra="ignore",
        case_sensitive=False,
    )

    instance_id: str = Field(default="lab-offline-instance", min_length=1, max_length=128)
    tenant_id: str = Field(default="lab-offline-tenant", min_length=1, max_length=128)
    environment: str = Field(default="lab-offline", min_length=1, max_length=64)
    read_only_mode: bool = Field(default=True)
    ai_enabled: bool = Field(default=False)
    persist_raw_by_default: bool = Field(default=False)
    api_host: str = Field(default="127.0.0.1")
    api_port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = Field(default="INFO")
    cors_allow_origins: list[str] = Field(default_factory=list)

    @field_validator("read_only_mode")
    @classmethod
    def _enforce_read_only_mvp(cls, value: bool) -> bool:
        if not value:
            raise ValueError("ORION_READ_ONLY_MODE must remain true during MVP.")
        return value

    @field_validator("ai_enabled")
    @classmethod
    def _enforce_ai_disabled_mvp(cls, value: bool) -> bool:
        if value:
            raise ValueError("ORION_AI_ENABLED must remain false during MVP.")
        return value

    @field_validator("persist_raw_by_default")
    @classmethod
    def _enforce_no_raw_persistence(cls, value: bool) -> bool:
        if value:
            raise ValueError("ORION_PERSIST_RAW_BY_DEFAULT must remain false.")
        return value

    @field_validator("cors_allow_origins")
    @classmethod
    def _reject_wildcard_cors(cls, origins: list[str]) -> list[str]:
        cleaned = [item.strip() for item in origins if item.strip()]
        if any(item == "*" for item in cleaned):
            raise ValueError("Wildcard CORS origin '*' is forbidden by S07.")
        return cleaned
