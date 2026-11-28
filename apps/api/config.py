"""Typed runtime configuration for the Orion Email Shield API & dashboard."""

from __future__ import annotations

import json
from typing import Annotated

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from packages.analyzers.ai.models import AiAnalyzerConfig, AiDeploymentMode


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
    cors_allow_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)

    # Visibility API + Dashboard session settings (T40-T41)
    database_url: str | None = Field(default=None, repr=False)
    session_secret: str | None = Field(default=None, repr=False)
    session_ttl_seconds: int = Field(default=28_800, ge=300, le=86_400)
    cookie_secure: bool = Field(default=True)
    auth_users_json: str | None = Field(default=None, repr=False)
    dashboard_dist_dir: str | None = Field(default=None)
    monitored_folders: str = Field(default="Inbox")
    login_rate_limit_max: int = Field(default=10, ge=1, le=100)
    login_rate_limit_window_seconds: int = Field(default=300, ge=30, le=3600)

    # Optional AI Triage Layer (ADR-0009 — disabled by default; requires explicit opt-in)
    ai_deployment_mode: AiDeploymentMode = Field(default="external_poc_approved")
    ai_consent_ref: str = Field(default="")
    ai_base_url: str = Field(default="https://api.deepseek.com/v1")
    ai_model: str = Field(default="deepseek-chat")
    ai_api_key: str | None = Field(default=None, repr=False)
    ai_timeout_seconds: float = Field(default=15.0, ge=1.0, le=120.0)
    ai_max_excerpt_chars: int = Field(default=1500, ge=200, le=4000)
    ai_max_output_tokens: int = Field(default=400, ge=100, le=1500)
    ai_max_calls_per_day: int = Field(default=100, ge=1, le=5000)
    ai_cascade_min_score: int = Field(default=15, ge=0, le=100)
    ai_max_additive_weight: int = Field(default=25, ge=0, le=25)
    ai_allowed_external_hosts: str = Field(default="api.deepseek.com,api.openai.com")
    confidential_domains: str = Field(default="")
    protected_domains: str = Field(default="")

    @field_validator("read_only_mode")
    @classmethod
    def _enforce_read_only_mvp(cls, value: bool) -> bool:
        if not value:
            raise ValueError("ORION_READ_ONLY_MODE must remain true during MVP.")
        return value

    def to_ai_config(self) -> AiAnalyzerConfig:
        """Build validated AiAnalyzerConfig from runtime API settings."""
        allowed_hosts = tuple(
            h.strip().lower() for h in self.ai_allowed_external_hosts.split(",") if h.strip()
        )
        conf = frozenset(
            d.strip().lower() for d in self.confidential_domains.split(",") if d.strip()
        )
        prot = frozenset(
            d.strip().lower() for d in self.protected_domains.split(",") if d.strip()
        )
        return AiAnalyzerConfig(
            enabled=self.ai_enabled,
            deployment_mode=self.ai_deployment_mode,
            consent_ref=self.ai_consent_ref.strip(),
            base_url=self.ai_base_url.strip(),
            model=self.ai_model.strip() or "deepseek-chat",
            api_key=self.ai_api_key,
            timeout_seconds=self.ai_timeout_seconds,
            max_excerpt_chars=self.ai_max_excerpt_chars,
            max_output_tokens=self.ai_max_output_tokens,
            max_calls_per_day=self.ai_max_calls_per_day,
            cascade_min_score=self.ai_cascade_min_score,
            max_additive_weight=self.ai_max_additive_weight,
            allowed_external_hosts=allowed_hosts,
            confidential_domains=conf,
            protected_domains=prot,
        )

    @model_validator(mode="after")
    def _validate_ai_opt_in_guardrails(self) -> ApiSettings:
        if self.ai_enabled:
            self.to_ai_config()
        return self

    @field_validator("persist_raw_by_default")
    @classmethod
    def _enforce_no_raw_persistence(cls, value: bool) -> bool:
        if value:
            raise ValueError("ORION_PERSIST_RAW_BY_DEFAULT must remain false.")
        return value

    @field_validator("cors_allow_origins", mode="before")
    @classmethod
    def _parse_cors_origins(cls, raw_value: object) -> list[str]:
        if raw_value is None:
            return []
        if isinstance(raw_value, str):
            stripped = raw_value.strip()
            if not stripped:
                return []
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                if not isinstance(parsed, list):
                    raise ValueError("ORION_CORS_ALLOW_ORIGINS JSON must decode to a list.")
                return [str(item) for item in parsed]
            return stripped.split(",")
        if isinstance(raw_value, list | tuple):
            return [str(item) for item in raw_value]
        raise ValueError("ORION_CORS_ALLOW_ORIGINS must be a list or comma-separated string.")

    @field_validator("cors_allow_origins")
    @classmethod
    def _reject_wildcard_cors(cls, origins: list[str]) -> list[str]:
        cleaned = [item.strip() for item in origins if item.strip()]
        if any(item == "*" for item in cleaned):
            raise ValueError("Wildcard CORS origin '*' is forbidden by S07.")
        return cleaned

    @field_validator("session_secret")
    @classmethod
    def _clean_placeholder_secret(cls, value: str | None) -> str | None:
        if value is None:
            return None
        clean = value.strip()
        if not clean or clean.startswith("CHANGE_ME_"):
            return None
        return clean
